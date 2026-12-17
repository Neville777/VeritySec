package multiagent

import (
	"fmt"
	"os"
	"strings"
)

const (
	// readFilePointerMaxHops bounds <persisted-output> pointer chasing. Real chains are one
	// hop (clear -> trunc); the extra hops cover older artifacts written by earlier builds.
	readFilePointerMaxHops = 4
	persistedSavedToMarker = "saved to: "
)

// persistedSavedToMarkers lists the "path follows" markers of eino's reduction notices in every
// language the library ships (reduction/consts.go): English "saved to: ", Chinese clear notice
// "工具结果已保存至: " and Chinese truncation notice "完整输出保存到: ". The language is a process
// global (adk.SetLanguage, pinned to English by InitADK), so Chinese notices only appear if that
// is changed or in artifacts written by a build that ran with Chinese.
var persistedSavedToMarkers = []string{persistedSavedToMarker, "工具结果已保存至: ", "完整输出保存到: "}

// readFilePathArg extracts the read_file file_path argument recorded by the execution binder.
func readFilePathArg(args map[string]interface{}) string {
	if len(args) == 0 {
		return ""
	}
	for _, key := range []string{"file_path", "path"} {
		if v, ok := args[key].(string); ok {
			if p := strings.TrimSpace(v); p != "" {
				return p
			}
		}
	}
	return ""
}

// persistedOutputPath extracts the target path from a <persisted-output> pointer. Both the
// truncation notice ("Full output saved to:") and the clear notice ("Tool result saved to:")
// share the "saved to: " marker.
func persistedOutputPath(content string) (string, bool) {
	if !strings.Contains(content, "<persisted-output>") {
		return "", false
	}
	idx, markerLen := -1, 0
	for _, m := range persistedSavedToMarkers {
		if i := strings.Index(content, m); i >= 0 && (idx < 0 || i < idx) {
			idx, markerLen = i, len(m)
		}
	}
	if idx < 0 {
		return "", false
	}
	rest := content[idx+markerLen:]
	if nl := strings.IndexAny(rest, "\r\n<。"); nl >= 0 {
		rest = rest[:nl]
	}
	path := strings.TrimSpace(rest)
	if path == "" {
		return "", false
	}
	return path, true
}

// resolvePersistedOutput follows persisted-output pointers to the real content. Clearing an
// already-spilled tool result stores the pointer itself in clear/<id>, so one read can land on
// a pointer-of-pointer; resolving here keeps read_file from returning a path instead of content.
//
// SECURITY: the pointer text is attacker-influenced (a file or scan output can contain a forged
// "<persisted-output>... saved to: /app/config.yaml" notice), so a pointer target is followed ONLY
// when it resolves, after symlinks, inside one of pointerRoots (this session's current or legacy
// reduction roots) and is not a denylisted secret name. No roots follows nothing.
func resolvePersistedOutput(content string, maxHops int, pointerRoots ...string) (string, string, bool) {
	resolved := false
	lastPath := ""
	for hop := 0; hop < maxHops; hop++ {
		path, ok := persistedOutputPath(content)
		if !ok {
			return content, lastPath, resolved
		}
		lastPath = path
		if !pointerTargetAllowed(path, pointerRoots...) {
			return content, lastPath, resolved
		}
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			return content, lastPath, resolved
		}
		content = string(data)
		resolved = true
	}
	return content, lastPath, resolved
}

// boundReadFileToolResult returns at most maxBytes for a read_file result. Unlike the generic
// spill path, it does not create a new artifact: the file already exists on disk, so the model is
// told to request another section of the same file with offset/limit. Re-reading without
// offset/limit therefore yields the same bounded view instead of a fresh pointer each round.
func boundReadFileToolResult(path, result string, maxBytes int, pointerRoots ...string) string {
	if maxBytes <= 0 || result == "" {
		return result
	}
	if resolved, finalPath, ok := resolvePersistedOutput(result, readFilePointerMaxHops, pointerRoots...); ok {
		result = resolved
		if finalPath != "" {
			path = finalPath
		}
	} else if pointerPath, isPointer := persistedOutputPath(result); isPointer {
		// The artifact is recorded but unreadable. Say so explicitly instead of handing the
		// model another pointer to chase.
		if !pointerTargetAllowed(pointerPath, pointerRoots...) {
			// Refused by the pointer guard (the guard itself is unchanged): typically an artifact spilled
			// before per-participant scoping, which lives at the session root, outside this participant's
			// reduction root. Tell the model why and how to get the data.
			return fmt.Sprintf(
				"Artifact unavailable: the output at %q was spilled before participant scoping (or lies outside this participant's workspace) and is not readable by this participant. Do not re-read this path. Retrieve the data by execution ID with query_execution_result or read_evidence, or re-run the tool to produce it again.",
				pointerPath,
			)
		}
		return fmt.Sprintf(
			"Artifact unavailable: the persisted file at %q could not be read. Do not re-read this path. Continue without this output, or retrieve it by execution ID with query_execution_result / read_evidence.",
			pointerPath,
		)
	}
	if len(result) <= maxBytes {
		return result
	}
	lines := strings.Count(result, "\n") + 1
	target := strings.TrimSpace(path)
	if target == "" {
		target = "(the file you just read)"
	}
	marker := fmt.Sprintf(
		"\n\n...[file view truncated: %d bytes, %d lines total. To read more, call read_file with file_path=%q, offset=<1-based line>, limit=200; do not re-read the whole file without offset/limit]...\n\n",
		len(result), lines, target,
	)
	return truncateBytesWithMarker(result, maxBytes, marker)
}
