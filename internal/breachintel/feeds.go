package breachintel

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

// FeedHandler pulls breach intelligence from public feeds on a schedule.
type FeedHandler struct {
	store  *Store
	logger *zap.Logger
	client *http.Client

	// Conditional fetch: skip re-downloading if the feed hasn't changed.
	cacheMu   sync.Mutex
	etagCache map[string]string // feed URL → ETag
	lmodCache map[string]string // feed URL → Last-Modified
}

func NewFeedHandler(store *Store, logger *zap.Logger) *FeedHandler {
	return &FeedHandler{
		store:     store,
		logger:    logger,
		client:    &http.Client{Timeout: 60 * time.Second},
		etagCache: make(map[string]string),
		lmodCache: make(map[string]string),
	}
}

func (h *FeedHandler) StartBackgroundRefresh(interval time.Duration) {
	go func() {
		h.FetchAllFeeds()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for range ticker.C {
			h.FetchAllFeeds()
		}
	}()
}

func (h *FeedHandler) FetchAllFeeds() {
	var wg sync.WaitGroup
	for _, feed := range DefaultFeeds {
		wg.Add(1)
		go func(f FeedSource) {
			defer wg.Done()
			h.logger.Info("fetching breach intel feed", zap.String("feed", f.Name))
			var count int
			var err error
			switch f.FeedType {
			case "cisa_kev":
				count, err = h.fetchCISAKEV(f)
			case "rss":
				count, err = h.fetchRSS(f)
			default:
				h.logger.Warn("unknown feed type", zap.String("type", f.FeedType))
				return
			}
			if rerr := h.store.db.RecordFeedSync("breachintel:"+f.Name, count, err); rerr != nil {
				h.logger.Debug("failed to persist feed sync state", zap.String("feed", f.Name), zap.Error(rerr))
			}
			if err != nil {
				h.logger.Warn("breach intel feed fetch failed", zap.String("feed", f.Name), zap.Error(err))
				return
			}
			h.logger.Info("breach intel feed ingested", zap.String("feed", f.Name), zap.Int("new_records", count))
		}(feed)
	}
	wg.Wait()
}

func (h *FeedHandler) fetchCISAKEV(feed FeedSource) (int, error) {
	body, err := h.conditionalGet(feed.URL)
	if err != nil {
		return 0, err
	}
	if body == nil {
		return 0, nil // 304 Not Modified
	}

	var catalog struct {
		Title           string `json:"title"`
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVEID             string `json:"cveID"`
			VendorProject     string `json:"vendorProject"`
			Product           string `json:"product"`
			VulnerabilityName string `json:"vulnerabilityName"`
			DateAdded         string `json:"dateAdded"`
			ShortDescription  string `json:"shortDescription"`
			RequiredAction    string `json:"requiredAction"`
			DueDate           string `json:"dueDate"`
			KnownRansom       string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &catalog); err != nil {
		return 0, fmt.Errorf("parse CISA KEV: %w", err)
	}

	cutoff := time.Now().AddDate(0, -3, 0)
	count := 0
	for _, v := range catalog.Vulnerabilities {
		added, _ := time.Parse("2006-01-02", v.DateAdded)
		if added.Before(cutoff) {
			continue
		}
		sourceURL := "https://www.cisa.gov/known-exploited-vulnerabilities-catalog#" + v.CVEID
		exists, _ := h.store.ExistsBySourceURL(sourceURL)
		if exists {
			continue
		}

		impact := "Known exploited vulnerability"
		if strings.EqualFold(v.KnownRansom, "Known") {
			impact += "; used in ransomware campaigns"
		}

		rec := &BreachRecord{
			Title:            fmt.Sprintf("CISA KEV: %s — %s %s", v.CVEID, v.VendorProject, v.Product),
			Source:           "CISA KEV Catalog",
			SourceURL:        sourceURL,
			PublishedAt:      added,
			Summary:          v.ShortDescription,
			AffectedSoftware: fmt.Sprintf("%s %s", v.VendorProject, v.Product),
			CVEIDs:           v.CVEID,
			Impact:           impact,
			Lessons:          v.RequiredAction,
			FeedName:         feed.Name,
		}
		if _, err := h.store.Upsert(rec); err != nil {
			h.logger.Warn("upsert KEV record failed", zap.String("cve", v.CVEID), zap.Error(err))
			continue
		}
		count++
	}
	return count, nil
}

func (h *FeedHandler) fetchRSS(feed FeedSource) (int, error) {
	body, err := h.conditionalGet(feed.URL)
	if err != nil {
		return 0, err
	}
	if body == nil {
		return 0, nil // 304 Not Modified
	}

	type rssItem struct {
		Title       string `xml:"title"`
		Link        string `xml:"link"`
		Description string `xml:"description"`
		PubDate     string `xml:"pubDate"`
		GUID        string `xml:"guid"`
	}
	type rssFeed struct {
		XMLName xml.Name  `xml:"rss"`
		Items   []rssItem `xml:"channel>item"`
	}

	var rss rssFeed
	if err := xml.Unmarshal(body, &rss); err != nil {
		return 0, fmt.Errorf("parse RSS %s: %w", feed.Name, err)
	}

	cutoff := time.Now().AddDate(0, -1, 0)
	count := 0
	for _, item := range rss.Items {
		pub := parseRSSDate(item.PubDate)
		if pub.Before(cutoff) {
			continue
		}
		link := item.Link
		if link == "" {
			link = item.GUID
		}
		if link != "" {
			exists, _ := h.store.ExistsBySourceURL(link)
			if exists {
				continue
			}
		}

		desc := stripHTML(item.Description)
		if len(desc) > 2000 {
			desc = desc[:2000] + "..."
		}

		rec := &BreachRecord{
			Title:       item.Title,
			Source:      feed.Name,
			SourceURL:   link,
			PublishedAt: pub,
			Summary:     desc,
			FeedName:    feed.Name,
		}
		if _, err := h.store.Upsert(rec); err != nil {
			h.logger.Warn("upsert RSS record failed", zap.String("title", item.Title), zap.Error(err))
			continue
		}
		count++
	}
	return count, nil
}

// conditionalGet performs an HTTP GET with If-None-Match / If-Modified-Since headers.
// Returns nil body on 304 Not Modified (no new data to process).
func (h *FeedHandler) conditionalGet(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "VeritySec/1.0 BreachIntelFeed")
	req.Header.Set("Accept", "application/json, application/xml, text/xml, */*")

	h.cacheMu.Lock()
	if etag := h.etagCache[url]; etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lmod := h.lmodCache[url]; lmod != "" {
		req.Header.Set("If-Modified-Since", lmod)
	}
	h.cacheMu.Unlock()

	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		h.logger.Debug("feed not modified, skipping", zap.String("url", url))
		return nil, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}

	// Cache response headers for next conditional request.
	h.cacheMu.Lock()
	if etag := resp.Header.Get("ETag"); etag != "" {
		h.etagCache[url] = etag
	}
	if lmod := resp.Header.Get("Last-Modified"); lmod != "" {
		h.lmodCache[url] = lmod
	}
	h.cacheMu.Unlock()

	return body, nil
}

func parseRSSDate(s string) time.Time {
	for _, layout := range []string{
		time.RFC1123Z,
		time.RFC1123,
		"Mon, 02 Jan 2006 15:04:05 MST",
		"2006-01-02T15:04:05Z07:00",
		"2006-01-02",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func stripHTML(s string) string {
	var out strings.Builder
	inTag := false
	for _, r := range s {
		if r == '<' {
			inTag = true
			continue
		}
		if r == '>' {
			inTag = false
			out.WriteRune(' ')
			continue
		}
		if !inTag {
			out.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(out.String()), " ")
}
