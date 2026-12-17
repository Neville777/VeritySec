package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Academy difficulty levels.
const (
	DifficultyBeginner     = "beginner"
	DifficultyIntermediate = "intermediate"
	DifficultyAdvanced     = "advanced"
	DifficultyExpert       = "expert"
)

// Academy statuses.
const (
	EnrollmentActive    = "active"
	EnrollmentPaused    = "paused"
	EnrollmentCompleted = "completed"
	EnrollmentDropped   = "dropped"

	ProgressNotStarted = "not_started"
	ProgressInProgress = "in_progress"
	ProgressCompleted  = "completed"
	ProgressFailed     = "failed"
	ProgressSkipped    = "skipped"

	LabProvisioning = "provisioning"
	LabRunning      = "running"
	LabStopped      = "stopped"
	LabFailed       = "failed"
	LabExpired      = "expired"
	LabDestroyed    = "destroyed"

	AssessmentPending    = "pending"
	AssessmentInProgress = "in_progress"
	AssessmentSubmitted  = "submitted"
	AssessmentEvaluated  = "evaluated"
	AssessmentPassed     = "passed"
	AssessmentFailed     = "failed"
)

var (
	ErrLearningPathNotFound = errors.New("learning path not found")
	ErrCourseNotFound       = errors.New("course not found")
	ErrLessonNotFound       = errors.New("lesson not found")
	ErrExerciseNotFound     = errors.New("exercise not found")
	ErrLabNotFound          = errors.New("lab not found")
	ErrLabInstanceNotFound  = errors.New("lab instance not found")
	ErrEnrollmentNotFound   = errors.New("enrollment not found")
	ErrProgressNotFound     = errors.New("progress not found")
	ErrAssessmentNotFound   = errors.New("assessment not found")
	ErrCompetencyNotFound   = errors.New("competency not found")
	ErrAlreadyEnrolled      = errors.New("already enrolled in this learning path")
)

func validDifficulty(s string) bool {
	switch s {
	case DifficultyBeginner, DifficultyIntermediate, DifficultyAdvanced, DifficultyExpert:
		return true
	}
	return false
}

// ---- Learning Paths ----

type LearningPath struct {
	ID                string          `json:"id"`
	Title             string          `json:"title"`
	Slug              string          `json:"slug"`
	Description       string          `json:"description"`
	Difficulty        string          `json:"difficulty"`
	Category          string          `json:"category"`
	Icon              string          `json:"icon"`
	SortOrder         int             `json:"sort_order"`
	Published         bool            `json:"published"`
	PrerequisitesJSON json.RawMessage `json:"prerequisites_json"`
	TagsJSON          json.RawMessage `json:"tags_json"`
	EstimatedHours    float64         `json:"estimated_hours"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
	// Computed fields (not stored).
	CourseCount   int `json:"course_count,omitempty"`
	EnrolledCount int `json:"enrolled_count,omitempty"`
}

const learningPathColumns = `id, title, slug, description, difficulty, category, icon, sort_order, published, prerequisites_json, tags_json, estimated_hours, created_at, updated_at`

func scanLearningPath(r rowScanner) (*LearningPath, error) {
	lp := &LearningPath{}
	var prereqs, tags string
	var published int
	if err := r.Scan(&lp.ID, &lp.Title, &lp.Slug, &lp.Description, &lp.Difficulty, &lp.Category, &lp.Icon, &lp.SortOrder, &published, &prereqs, &tags, &lp.EstimatedHours, &lp.CreatedAt, &lp.UpdatedAt); err != nil {
		return nil, err
	}
	lp.Published = published != 0
	lp.PrerequisitesJSON = json.RawMessage(prereqs)
	lp.TagsJSON = json.RawMessage(tags)
	return lp, nil
}

func (db *DB) CreateLearningPath(lp *LearningPath) (*LearningPath, error) {
	lp.Title = strings.TrimSpace(lp.Title)
	if lp.Title == "" {
		return nil, errors.New("title is required")
	}
	lp.Slug = strings.TrimSpace(lp.Slug)
	if lp.Slug == "" {
		return nil, errors.New("slug is required")
	}
	if lp.Difficulty == "" {
		lp.Difficulty = DifficultyBeginner
	}
	if !validDifficulty(lp.Difficulty) {
		return nil, fmt.Errorf("invalid difficulty %q", lp.Difficulty)
	}
	if len(lp.PrerequisitesJSON) == 0 {
		lp.PrerequisitesJSON = json.RawMessage("[]")
	}
	if len(lp.TagsJSON) == 0 {
		lp.TagsJSON = json.RawMessage("[]")
	}
	lp.ID = uuid.New().String()
	lp.CreatedAt = time.Now().UTC()
	lp.UpdatedAt = lp.CreatedAt
	published := 0
	if lp.Published {
		published = 1
	}
	_, err := db.Exec(`INSERT INTO academy_learning_paths (id, title, slug, description, difficulty, category, icon, sort_order, published, prerequisites_json, tags_json, estimated_hours, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		lp.ID, lp.Title, lp.Slug, lp.Description, lp.Difficulty, lp.Category, lp.Icon, lp.SortOrder, published, string(lp.PrerequisitesJSON), string(lp.TagsJSON), lp.EstimatedHours, lp.CreatedAt, lp.UpdatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("learning path with slug %q already exists", lp.Slug)
		}
		return nil, fmt.Errorf("failed to create learning path: %w", err)
	}
	return lp, nil
}

func (db *DB) GetLearningPath(id string) (*LearningPath, error) {
	lp, err := scanLearningPath(db.QueryRow(`SELECT `+learningPathColumns+` FROM academy_learning_paths WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrLearningPathNotFound
	}
	return lp, err
}

func (db *DB) GetLearningPathBySlug(slug string) (*LearningPath, error) {
	lp, err := scanLearningPath(db.QueryRow(`SELECT `+learningPathColumns+` FROM academy_learning_paths WHERE slug = ?`, slug))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrLearningPathNotFound
	}
	return lp, err
}

func (db *DB) ListLearningPaths(publishedOnly bool) ([]*LearningPath, error) {
	q := `SELECT ` + learningPathColumns + ` FROM academy_learning_paths`
	var args []interface{}
	if publishedOnly {
		q += ` WHERE published = 1`
	}
	q += ` ORDER BY sort_order, title`
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*LearningPath{}
	for rows.Next() {
		lp, err := scanLearningPath(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, lp)
	}
	return out, rows.Err()
}

func (db *DB) UpdateLearningPath(id string, lp *LearningPath) (*LearningPath, error) {
	lp.Title = strings.TrimSpace(lp.Title)
	if lp.Title == "" {
		return nil, errors.New("title is required")
	}
	if lp.Difficulty != "" && !validDifficulty(lp.Difficulty) {
		return nil, fmt.Errorf("invalid difficulty %q", lp.Difficulty)
	}
	if len(lp.PrerequisitesJSON) == 0 {
		lp.PrerequisitesJSON = json.RawMessage("[]")
	}
	if len(lp.TagsJSON) == 0 {
		lp.TagsJSON = json.RawMessage("[]")
	}
	lp.UpdatedAt = time.Now().UTC()
	published := 0
	if lp.Published {
		published = 1
	}
	res, err := db.Exec(`UPDATE academy_learning_paths SET title=?, slug=?, description=?, difficulty=?, category=?, icon=?, sort_order=?, published=?, prerequisites_json=?, tags_json=?, estimated_hours=?, updated_at=? WHERE id=?`,
		lp.Title, lp.Slug, lp.Description, lp.Difficulty, lp.Category, lp.Icon, lp.SortOrder, published, string(lp.PrerequisitesJSON), string(lp.TagsJSON), lp.EstimatedHours, lp.UpdatedAt, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrLearningPathNotFound
	}
	return db.GetLearningPath(id)
}

func (db *DB) DeleteLearningPath(id string) error {
	res, err := db.Exec(`DELETE FROM academy_learning_paths WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLearningPathNotFound
	}
	return nil
}

// ---- Courses ----

type Course struct {
	ID                string          `json:"id"`
	LearningPathID    string          `json:"learning_path_id"`
	Title             string          `json:"title"`
	Slug              string          `json:"slug"`
	Description       string          `json:"description"`
	Difficulty        string          `json:"difficulty"`
	SortOrder         int             `json:"sort_order"`
	Published         bool            `json:"published"`
	PrerequisitesJSON json.RawMessage `json:"prerequisites_json"`
	ObjectivesJSON    json.RawMessage `json:"objectives_json"`
	EstimatedMinutes  int             `json:"estimated_minutes"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
	LessonCount       int             `json:"lesson_count,omitempty"`
}

const courseColumns = `id, learning_path_id, title, slug, description, difficulty, sort_order, published, prerequisites_json, objectives_json, estimated_minutes, created_at, updated_at`

func scanCourse(r rowScanner) (*Course, error) {
	c := &Course{}
	var prereqs, objectives string
	var published int
	if err := r.Scan(&c.ID, &c.LearningPathID, &c.Title, &c.Slug, &c.Description, &c.Difficulty, &c.SortOrder, &published, &prereqs, &objectives, &c.EstimatedMinutes, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	c.Published = published != 0
	c.PrerequisitesJSON = json.RawMessage(prereqs)
	c.ObjectivesJSON = json.RawMessage(objectives)
	return c, nil
}

func (db *DB) CreateCourse(c *Course) (*Course, error) {
	c.Title = strings.TrimSpace(c.Title)
	if c.Title == "" {
		return nil, errors.New("title is required")
	}
	c.Slug = strings.TrimSpace(c.Slug)
	if c.Slug == "" {
		return nil, errors.New("slug is required")
	}
	if c.LearningPathID == "" {
		return nil, errors.New("learning_path_id is required")
	}
	if c.Difficulty == "" {
		c.Difficulty = DifficultyBeginner
	}
	if !validDifficulty(c.Difficulty) {
		return nil, fmt.Errorf("invalid difficulty %q", c.Difficulty)
	}
	if len(c.PrerequisitesJSON) == 0 {
		c.PrerequisitesJSON = json.RawMessage("[]")
	}
	if len(c.ObjectivesJSON) == 0 {
		c.ObjectivesJSON = json.RawMessage("[]")
	}
	c.ID = uuid.New().String()
	c.CreatedAt = time.Now().UTC()
	c.UpdatedAt = c.CreatedAt
	published := 0
	if c.Published {
		published = 1
	}
	_, err := db.Exec(`INSERT INTO academy_courses (id, learning_path_id, title, slug, description, difficulty, sort_order, published, prerequisites_json, objectives_json, estimated_minutes, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.LearningPathID, c.Title, c.Slug, c.Description, c.Difficulty, c.SortOrder, published, string(c.PrerequisitesJSON), string(c.ObjectivesJSON), c.EstimatedMinutes, c.CreatedAt, c.UpdatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("course with slug %q already exists in this path", c.Slug)
		}
		return nil, fmt.Errorf("failed to create course: %w", err)
	}
	return c, nil
}

func (db *DB) GetCourse(id string) (*Course, error) {
	c, err := scanCourse(db.QueryRow(`SELECT `+courseColumns+` FROM academy_courses WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCourseNotFound
	}
	return c, err
}

func (db *DB) ListCourses(learningPathID string, publishedOnly bool) ([]*Course, error) {
	q := `SELECT ` + courseColumns + ` FROM academy_courses WHERE learning_path_id = ?`
	args := []interface{}{learningPathID}
	if publishedOnly {
		q += ` AND published = 1`
	}
	q += ` ORDER BY sort_order, title`
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Course{}
	for rows.Next() {
		c, err := scanCourse(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (db *DB) UpdateCourse(id string, c *Course) (*Course, error) {
	c.Title = strings.TrimSpace(c.Title)
	if c.Title == "" {
		return nil, errors.New("title is required")
	}
	if c.Difficulty != "" && !validDifficulty(c.Difficulty) {
		return nil, fmt.Errorf("invalid difficulty %q", c.Difficulty)
	}
	if len(c.PrerequisitesJSON) == 0 {
		c.PrerequisitesJSON = json.RawMessage("[]")
	}
	if len(c.ObjectivesJSON) == 0 {
		c.ObjectivesJSON = json.RawMessage("[]")
	}
	c.UpdatedAt = time.Now().UTC()
	published := 0
	if c.Published {
		published = 1
	}
	res, err := db.Exec(`UPDATE academy_courses SET title=?, slug=?, description=?, difficulty=?, sort_order=?, published=?, prerequisites_json=?, objectives_json=?, estimated_minutes=?, updated_at=? WHERE id=?`,
		c.Title, c.Slug, c.Description, c.Difficulty, c.SortOrder, published, string(c.PrerequisitesJSON), string(c.ObjectivesJSON), c.EstimatedMinutes, c.UpdatedAt, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrCourseNotFound
	}
	return db.GetCourse(id)
}

func (db *DB) DeleteCourse(id string) error {
	res, err := db.Exec(`DELETE FROM academy_courses WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrCourseNotFound
	}
	return nil
}

// ---- Lessons ----

type Lesson struct {
	ID               string          `json:"id"`
	CourseID         string          `json:"course_id"`
	Title            string          `json:"title"`
	Slug             string          `json:"slug"`
	Description      string          `json:"description"`
	ContentJSON      json.RawMessage `json:"content_json"`
	SortOrder        int             `json:"sort_order"`
	Published        bool            `json:"published"`
	LessonType       string          `json:"lesson_type"`
	EstimatedMinutes int             `json:"estimated_minutes"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
	ExerciseCount    int             `json:"exercise_count,omitempty"`
}

const lessonColumns = `id, course_id, title, slug, description, content_json, sort_order, published, lesson_type, estimated_minutes, created_at, updated_at`

func scanLesson(r rowScanner) (*Lesson, error) {
	l := &Lesson{}
	var content string
	var published int
	if err := r.Scan(&l.ID, &l.CourseID, &l.Title, &l.Slug, &l.Description, &content, &l.SortOrder, &published, &l.LessonType, &l.EstimatedMinutes, &l.CreatedAt, &l.UpdatedAt); err != nil {
		return nil, err
	}
	l.Published = published != 0
	l.ContentJSON = json.RawMessage(content)
	return l, nil
}

func (db *DB) CreateLesson(l *Lesson) (*Lesson, error) {
	l.Title = strings.TrimSpace(l.Title)
	if l.Title == "" {
		return nil, errors.New("title is required")
	}
	l.Slug = strings.TrimSpace(l.Slug)
	if l.Slug == "" {
		return nil, errors.New("slug is required")
	}
	if l.CourseID == "" {
		return nil, errors.New("course_id is required")
	}
	if l.LessonType == "" {
		l.LessonType = "guided"
	}
	if len(l.ContentJSON) == 0 {
		l.ContentJSON = json.RawMessage("{}")
	}
	l.ID = uuid.New().String()
	l.CreatedAt = time.Now().UTC()
	l.UpdatedAt = l.CreatedAt
	published := 0
	if l.Published {
		published = 1
	}
	_, err := db.Exec(`INSERT INTO academy_lessons (id, course_id, title, slug, description, content_json, sort_order, published, lesson_type, estimated_minutes, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		l.ID, l.CourseID, l.Title, l.Slug, l.Description, string(l.ContentJSON), l.SortOrder, published, l.LessonType, l.EstimatedMinutes, l.CreatedAt, l.UpdatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, fmt.Errorf("lesson with slug %q already exists in this course", l.Slug)
		}
		return nil, fmt.Errorf("failed to create lesson: %w", err)
	}
	return l, nil
}

func (db *DB) GetLesson(id string) (*Lesson, error) {
	l, err := scanLesson(db.QueryRow(`SELECT `+lessonColumns+` FROM academy_lessons WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrLessonNotFound
	}
	return l, err
}

func (db *DB) ListLessons(courseID string, publishedOnly bool) ([]*Lesson, error) {
	q := `SELECT ` + lessonColumns + ` FROM academy_lessons WHERE course_id = ?`
	args := []interface{}{courseID}
	if publishedOnly {
		q += ` AND published = 1`
	}
	q += ` ORDER BY sort_order, title`
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Lesson{}
	for rows.Next() {
		l, err := scanLesson(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (db *DB) UpdateLesson(id string, l *Lesson) (*Lesson, error) {
	l.Title = strings.TrimSpace(l.Title)
	if l.Title == "" {
		return nil, errors.New("title is required")
	}
	if len(l.ContentJSON) == 0 {
		l.ContentJSON = json.RawMessage("{}")
	}
	l.UpdatedAt = time.Now().UTC()
	published := 0
	if l.Published {
		published = 1
	}
	res, err := db.Exec(`UPDATE academy_lessons SET title=?, slug=?, description=?, content_json=?, sort_order=?, published=?, lesson_type=?, estimated_minutes=?, updated_at=? WHERE id=?`,
		l.Title, l.Slug, l.Description, string(l.ContentJSON), l.SortOrder, published, l.LessonType, l.EstimatedMinutes, l.UpdatedAt, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrLessonNotFound
	}
	return db.GetLesson(id)
}

func (db *DB) DeleteLesson(id string) error {
	res, err := db.Exec(`DELETE FROM academy_lessons WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLessonNotFound
	}
	return nil
}

// ---- Exercises ----

type Exercise struct {
	ID                  string          `json:"id"`
	LessonID            string          `json:"lesson_id"`
	Title               string          `json:"title"`
	Description         string          `json:"description"`
	Objective           string          `json:"objective"`
	SortOrder           int             `json:"sort_order"`
	ExerciseType        string          `json:"exercise_type"`
	InstructionsJSON    json.RawMessage `json:"instructions_json"`
	HintsJSON           json.RawMessage `json:"hints_json"`
	ExpectedToolsJSON   json.RawMessage `json:"expected_tools_json"`
	SuccessCriteriaJSON json.RawMessage `json:"success_criteria_json"`
	MaxAttempts         int             `json:"max_attempts"`
	Points              int             `json:"points"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

const exerciseColumns = `id, lesson_id, title, description, objective, sort_order, exercise_type, instructions_json, hints_json, expected_tools_json, success_criteria_json, max_attempts, points, created_at, updated_at`

func scanExercise(r rowScanner) (*Exercise, error) {
	e := &Exercise{}
	var instructions, hints, tools, criteria string
	if err := r.Scan(&e.ID, &e.LessonID, &e.Title, &e.Description, &e.Objective, &e.SortOrder, &e.ExerciseType, &instructions, &hints, &tools, &criteria, &e.MaxAttempts, &e.Points, &e.CreatedAt, &e.UpdatedAt); err != nil {
		return nil, err
	}
	e.InstructionsJSON = json.RawMessage(instructions)
	e.HintsJSON = json.RawMessage(hints)
	e.ExpectedToolsJSON = json.RawMessage(tools)
	e.SuccessCriteriaJSON = json.RawMessage(criteria)
	return e, nil
}

func defaultJSONArray(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage("[]")
	}
	return raw
}

func defaultJSONObject(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage("{}")
	}
	return raw
}

func (db *DB) CreateExercise(e *Exercise) (*Exercise, error) {
	e.Title = strings.TrimSpace(e.Title)
	if e.Title == "" {
		return nil, errors.New("title is required")
	}
	if e.LessonID == "" {
		return nil, errors.New("lesson_id is required")
	}
	if e.ExerciseType == "" {
		e.ExerciseType = "guided"
	}
	e.InstructionsJSON = defaultJSONArray(e.InstructionsJSON)
	e.HintsJSON = defaultJSONArray(e.HintsJSON)
	e.ExpectedToolsJSON = defaultJSONArray(e.ExpectedToolsJSON)
	e.SuccessCriteriaJSON = defaultJSONObject(e.SuccessCriteriaJSON)
	e.ID = uuid.New().String()
	e.CreatedAt = time.Now().UTC()
	e.UpdatedAt = e.CreatedAt
	_, err := db.Exec(`INSERT INTO academy_exercises (id, lesson_id, title, description, objective, sort_order, exercise_type, instructions_json, hints_json, expected_tools_json, success_criteria_json, max_attempts, points, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.LessonID, e.Title, e.Description, e.Objective, e.SortOrder, e.ExerciseType, string(e.InstructionsJSON), string(e.HintsJSON), string(e.ExpectedToolsJSON), string(e.SuccessCriteriaJSON), e.MaxAttempts, e.Points, e.CreatedAt, e.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("failed to create exercise: %w", err)
	}
	return e, nil
}

func (db *DB) GetExercise(id string) (*Exercise, error) {
	e, err := scanExercise(db.QueryRow(`SELECT `+exerciseColumns+` FROM academy_exercises WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrExerciseNotFound
	}
	return e, err
}

func (db *DB) ListExercises(lessonID string) ([]*Exercise, error) {
	rows, err := db.Query(`SELECT `+exerciseColumns+` FROM academy_exercises WHERE lesson_id = ? ORDER BY sort_order, title`, lessonID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Exercise{}
	for rows.Next() {
		e, err := scanExercise(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (db *DB) UpdateExercise(id string, e *Exercise) (*Exercise, error) {
	e.Title = strings.TrimSpace(e.Title)
	if e.Title == "" {
		return nil, errors.New("title is required")
	}
	e.InstructionsJSON = defaultJSONArray(e.InstructionsJSON)
	e.HintsJSON = defaultJSONArray(e.HintsJSON)
	e.ExpectedToolsJSON = defaultJSONArray(e.ExpectedToolsJSON)
	e.SuccessCriteriaJSON = defaultJSONObject(e.SuccessCriteriaJSON)
	e.UpdatedAt = time.Now().UTC()
	res, err := db.Exec(`UPDATE academy_exercises SET title=?, description=?, objective=?, sort_order=?, exercise_type=?, instructions_json=?, hints_json=?, expected_tools_json=?, success_criteria_json=?, max_attempts=?, points=?, updated_at=? WHERE id=?`,
		e.Title, e.Description, e.Objective, e.SortOrder, e.ExerciseType, string(e.InstructionsJSON), string(e.HintsJSON), string(e.ExpectedToolsJSON), string(e.SuccessCriteriaJSON), e.MaxAttempts, e.Points, e.UpdatedAt, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrExerciseNotFound
	}
	return db.GetExercise(id)
}

func (db *DB) DeleteExercise(id string) error {
	res, err := db.Exec(`DELETE FROM academy_exercises WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrExerciseNotFound
	}
	return nil
}

// ---- Labs ----

type Lab struct {
	ID                 string          `json:"id"`
	Title              string          `json:"title"`
	Description        string          `json:"description"`
	LabType            string          `json:"lab_type"`
	Image              string          `json:"image"`
	ComposeJSON        json.RawMessage `json:"compose_json"`
	NetworkPolicy      string          `json:"network_policy"`
	ResourceLimitsJSON json.RawMessage `json:"resource_limits_json"`
	TargetsJSON        json.RawMessage `json:"targets_json"`
	SetupScript        string          `json:"setup_script"`
	TeardownScript     string          `json:"teardown_script"`
	TimeoutMinutes     int             `json:"timeout_minutes"`
	Published          bool            `json:"published"`
	CreatedAt          time.Time       `json:"created_at"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

const labColumns = `id, title, description, lab_type, image, compose_json, network_policy, resource_limits_json, targets_json, setup_script, teardown_script, timeout_minutes, published, created_at, updated_at`

func scanLab(r rowScanner) (*Lab, error) {
	lb := &Lab{}
	var compose, limits, targets string
	var published int
	if err := r.Scan(&lb.ID, &lb.Title, &lb.Description, &lb.LabType, &lb.Image, &compose, &lb.NetworkPolicy, &limits, &targets, &lb.SetupScript, &lb.TeardownScript, &lb.TimeoutMinutes, &published, &lb.CreatedAt, &lb.UpdatedAt); err != nil {
		return nil, err
	}
	lb.Published = published != 0
	lb.ComposeJSON = json.RawMessage(compose)
	lb.ResourceLimitsJSON = json.RawMessage(limits)
	lb.TargetsJSON = json.RawMessage(targets)
	return lb, nil
}

func (db *DB) CreateLab(lb *Lab) (*Lab, error) {
	lb.Title = strings.TrimSpace(lb.Title)
	if lb.Title == "" {
		return nil, errors.New("title is required")
	}
	if lb.LabType == "" {
		lb.LabType = "docker"
	}
	if lb.NetworkPolicy == "" {
		lb.NetworkPolicy = "isolated"
	}
	if lb.TimeoutMinutes == 0 {
		lb.TimeoutMinutes = 60
	}
	lb.ComposeJSON = defaultJSONObject(lb.ComposeJSON)
	lb.ResourceLimitsJSON = defaultJSONObject(lb.ResourceLimitsJSON)
	lb.TargetsJSON = defaultJSONArray(lb.TargetsJSON)
	lb.ID = uuid.New().String()
	lb.CreatedAt = time.Now().UTC()
	lb.UpdatedAt = lb.CreatedAt
	published := 0
	if lb.Published {
		published = 1
	}
	_, err := db.Exec(`INSERT INTO academy_labs (id, title, description, lab_type, image, compose_json, network_policy, resource_limits_json, targets_json, setup_script, teardown_script, timeout_minutes, published, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		lb.ID, lb.Title, lb.Description, lb.LabType, lb.Image, string(lb.ComposeJSON), lb.NetworkPolicy, string(lb.ResourceLimitsJSON), string(lb.TargetsJSON), lb.SetupScript, lb.TeardownScript, lb.TimeoutMinutes, published, lb.CreatedAt, lb.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("failed to create lab: %w", err)
	}
	return lb, nil
}

func (db *DB) GetLab(id string) (*Lab, error) {
	lb, err := scanLab(db.QueryRow(`SELECT `+labColumns+` FROM academy_labs WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrLabNotFound
	}
	return lb, err
}

func (db *DB) ListLabs(publishedOnly bool) ([]*Lab, error) {
	q := `SELECT ` + labColumns + ` FROM academy_labs`
	if publishedOnly {
		q += ` WHERE published = 1`
	}
	q += ` ORDER BY title`
	rows, err := db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Lab{}
	for rows.Next() {
		lb, err := scanLab(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, lb)
	}
	return out, rows.Err()
}

func (db *DB) UpdateLab(id string, lb *Lab) (*Lab, error) {
	lb.Title = strings.TrimSpace(lb.Title)
	if lb.Title == "" {
		return nil, errors.New("title is required")
	}
	lb.ComposeJSON = defaultJSONObject(lb.ComposeJSON)
	lb.ResourceLimitsJSON = defaultJSONObject(lb.ResourceLimitsJSON)
	lb.TargetsJSON = defaultJSONArray(lb.TargetsJSON)
	lb.UpdatedAt = time.Now().UTC()
	published := 0
	if lb.Published {
		published = 1
	}
	res, err := db.Exec(`UPDATE academy_labs SET title=?, description=?, lab_type=?, image=?, compose_json=?, network_policy=?, resource_limits_json=?, targets_json=?, setup_script=?, teardown_script=?, timeout_minutes=?, published=?, updated_at=? WHERE id=?`,
		lb.Title, lb.Description, lb.LabType, lb.Image, string(lb.ComposeJSON), lb.NetworkPolicy, string(lb.ResourceLimitsJSON), string(lb.TargetsJSON), lb.SetupScript, lb.TeardownScript, lb.TimeoutMinutes, published, lb.UpdatedAt, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrLabNotFound
	}
	return db.GetLab(id)
}

func (db *DB) DeleteLab(id string) error {
	res, err := db.Exec(`DELETE FROM academy_labs WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLabNotFound
	}
	return nil
}

// ---- Lab Instances ----

type LabInstance struct {
	ID                   string          `json:"id"`
	LabID                string          `json:"lab_id"`
	UserID               string          `json:"user_id"`
	Status               string          `json:"status"`
	ContainerIDsJSON     json.RawMessage `json:"container_ids_json"`
	TargetsJSON          json.RawMessage `json:"targets_json"`
	SandboxContainerID   string          `json:"sandbox_container_id,omitempty"`
	SandboxContainerName string          `json:"sandbox_container_name,omitempty"`
	TargetIP             string          `json:"target_ip,omitempty"`
	EngagementID         string          `json:"engagement_id,omitempty"`
	StartedAt            *time.Time      `json:"started_at"`
	ExpiresAt            *time.Time      `json:"expires_at"`
	StoppedAt            *time.Time      `json:"stopped_at"`
	CreatedAt            time.Time       `json:"created_at"`
	UpdatedAt            time.Time       `json:"updated_at"`
}

const labInstanceColumns = `id, lab_id, user_id, status, container_ids_json, targets_json, COALESCE(sandbox_container_id, ''), COALESCE(sandbox_container_name, ''), COALESCE(target_ip, ''), COALESCE(engagement_id, ''), started_at, expires_at, stopped_at, created_at, updated_at`

func scanLabInstance(r rowScanner) (*LabInstance, error) {
	li := &LabInstance{}
	var containers, targets string
	if err := r.Scan(&li.ID, &li.LabID, &li.UserID, &li.Status, &containers, &targets, &li.SandboxContainerID, &li.SandboxContainerName, &li.TargetIP, &li.EngagementID, &li.StartedAt, &li.ExpiresAt, &li.StoppedAt, &li.CreatedAt, &li.UpdatedAt); err != nil {
		return nil, err
	}
	li.ContainerIDsJSON = json.RawMessage(containers)
	li.TargetsJSON = json.RawMessage(targets)
	return li, nil
}

func (db *DB) CreateLabInstance(li *LabInstance) (*LabInstance, error) {
	if li.LabID == "" {
		return nil, errors.New("lab_id is required")
	}
	if li.Status == "" {
		li.Status = LabProvisioning
	}
	li.ContainerIDsJSON = defaultJSONArray(li.ContainerIDsJSON)
	li.TargetsJSON = defaultJSONArray(li.TargetsJSON)
	li.ID = uuid.New().String()
	li.CreatedAt = time.Now().UTC()
	li.UpdatedAt = li.CreatedAt
	_, err := db.Exec(`INSERT INTO academy_lab_instances (id, lab_id, user_id, status, container_ids_json, targets_json, sandbox_container_id, sandbox_container_name, target_ip, engagement_id, started_at, expires_at, stopped_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		li.ID, li.LabID, li.UserID, li.Status, string(li.ContainerIDsJSON), string(li.TargetsJSON), li.SandboxContainerID, li.SandboxContainerName, li.TargetIP, li.EngagementID, li.StartedAt, li.ExpiresAt, li.StoppedAt, li.CreatedAt, li.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("failed to create lab instance: %w", err)
	}
	return li, nil
}

func (db *DB) GetLabInstance(id string) (*LabInstance, error) {
	li, err := scanLabInstance(db.QueryRow(`SELECT `+labInstanceColumns+` FROM academy_lab_instances WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrLabInstanceNotFound
	}
	return li, err
}

func (db *DB) ListLabInstances(userID string) ([]*LabInstance, error) {
	q := `SELECT ` + labInstanceColumns + ` FROM academy_lab_instances WHERE user_id = ? ORDER BY created_at DESC`
	rows, err := db.Query(q, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*LabInstance{}
	for rows.Next() {
		li, err := scanLabInstance(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, li)
	}
	return out, rows.Err()
}

func (db *DB) UpdateLabInstanceStatus(id, status string) error {
	now := time.Now().UTC()
	_, err := db.Exec(`UPDATE academy_lab_instances SET status=?, updated_at=? WHERE id=?`, status, now, id)
	return err
}

func (db *DB) UpdateLabInstance(li *LabInstance) error {
	li.UpdatedAt = time.Now().UTC()
	li.ContainerIDsJSON = defaultJSONArray(li.ContainerIDsJSON)
	li.TargetsJSON = defaultJSONArray(li.TargetsJSON)
	_, err := db.Exec(`UPDATE academy_lab_instances SET status=?, container_ids_json=?, targets_json=?, sandbox_container_id=?, sandbox_container_name=?, target_ip=?, engagement_id=?, started_at=?, expires_at=?, stopped_at=?, updated_at=? WHERE id=?`,
		li.Status, string(li.ContainerIDsJSON), string(li.TargetsJSON), li.SandboxContainerID, li.SandboxContainerName, li.TargetIP, li.EngagementID, li.StartedAt, li.ExpiresAt, li.StoppedAt, li.UpdatedAt, li.ID)
	return err
}

func (db *DB) StopLabInstance(id string) error {
	now := time.Now().UTC()
	_, err := db.Exec(`UPDATE academy_lab_instances SET status=?, stopped_at=?, updated_at=? WHERE id=?`, LabStopped, now, now, id)
	return err
}

// ---- Enrollments ----

type Enrollment struct {
	ID             string     `json:"id"`
	UserID         string     `json:"user_id"`
	LearningPathID string     `json:"learning_path_id"`
	Status         string     `json:"status"`
	EnrolledAt     time.Time  `json:"enrolled_at"`
	CompletedAt    *time.Time `json:"completed_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

const enrollmentColumns = `id, user_id, learning_path_id, status, enrolled_at, completed_at, updated_at`

func scanEnrollment(r rowScanner) (*Enrollment, error) {
	e := &Enrollment{}
	if err := r.Scan(&e.ID, &e.UserID, &e.LearningPathID, &e.Status, &e.EnrolledAt, &e.CompletedAt, &e.UpdatedAt); err != nil {
		return nil, err
	}
	return e, nil
}

func (db *DB) CreateEnrollment(e *Enrollment) (*Enrollment, error) {
	if e.UserID == "" {
		return nil, errors.New("user_id is required")
	}
	if e.LearningPathID == "" {
		return nil, errors.New("learning_path_id is required")
	}
	var exists int
	if err := db.QueryRow(`SELECT COUNT(*) FROM academy_enrollments WHERE user_id = ? AND learning_path_id = ?`, e.UserID, e.LearningPathID).Scan(&exists); err == nil && exists > 0 {
		return nil, ErrAlreadyEnrolled
	}
	e.ID = uuid.New().String()
	e.Status = EnrollmentActive
	e.EnrolledAt = time.Now().UTC()
	e.UpdatedAt = e.EnrolledAt
	_, err := db.Exec(`INSERT INTO academy_enrollments (id, user_id, learning_path_id, status, enrolled_at, completed_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.UserID, e.LearningPathID, e.Status, e.EnrolledAt, e.CompletedAt, e.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("failed to create enrollment: %w", err)
	}
	return e, nil
}

func (db *DB) GetEnrollment(id string) (*Enrollment, error) {
	e, err := scanEnrollment(db.QueryRow(`SELECT `+enrollmentColumns+` FROM academy_enrollments WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrEnrollmentNotFound
	}
	return e, err
}

func (db *DB) ListEnrollments(userID string) ([]*Enrollment, error) {
	rows, err := db.Query(`SELECT `+enrollmentColumns+` FROM academy_enrollments WHERE user_id = ? ORDER BY enrolled_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Enrollment{}
	for rows.Next() {
		e, err := scanEnrollment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (db *DB) UpdateEnrollmentStatus(id, status string) (*Enrollment, error) {
	now := time.Now().UTC()
	var completedAt *time.Time
	if status == EnrollmentCompleted {
		completedAt = &now
	}
	res, err := db.Exec(`UPDATE academy_enrollments SET status=?, completed_at=?, updated_at=? WHERE id=?`, status, completedAt, now, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrEnrollmentNotFound
	}
	return db.GetEnrollment(id)
}

// ---- Progress ----

type Progress struct {
	ID             string          `json:"id"`
	UserID         string          `json:"user_id"`
	ExerciseID     string          `json:"exercise_id"`
	Status         string          `json:"status"`
	Score          int             `json:"score"`
	Attempts       int             `json:"attempts"`
	FeedbackJSON   json.RawMessage `json:"feedback_json"`
	StartedAt      *time.Time      `json:"started_at"`
	CompletedAt    *time.Time      `json:"completed_at"`
	LastAttemptAt  *time.Time      `json:"last_attempt_at"`
	ConversationID string          `json:"conversation_id,omitempty"`
	LabInstanceID  string          `json:"lab_instance_id,omitempty"`
	BestScore      int             `json:"best_score"`
	TotalAttempts  int             `json:"total_attempts"`
	LastAttemptID  string          `json:"last_attempt_id,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

const progressColumns = `id, user_id, exercise_id, status, score, attempts, feedback_json, started_at, completed_at, last_attempt_at, COALESCE(conversation_id, ''), COALESCE(lab_instance_id, ''), COALESCE(best_score, 0), COALESCE(total_attempts, 0), COALESCE(last_attempt_id, ''), created_at, updated_at`

func scanProgress(r rowScanner) (*Progress, error) {
	p := &Progress{}
	var feedback string
	if err := r.Scan(&p.ID, &p.UserID, &p.ExerciseID, &p.Status, &p.Score, &p.Attempts, &feedback, &p.StartedAt, &p.CompletedAt, &p.LastAttemptAt, &p.ConversationID, &p.LabInstanceID, &p.BestScore, &p.TotalAttempts, &p.LastAttemptID, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	p.FeedbackJSON = json.RawMessage(feedback)
	return p, nil
}

func (db *DB) GetOrCreateProgress(userID, exerciseID string) (*Progress, error) {
	p, err := scanProgress(db.QueryRow(`SELECT `+progressColumns+` FROM academy_progress WHERE user_id = ? AND exercise_id = ?`, userID, exerciseID))
	if err == nil {
		return p, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	p = &Progress{
		ID:           uuid.New().String(),
		UserID:       userID,
		ExerciseID:   exerciseID,
		Status:       ProgressNotStarted,
		FeedbackJSON: json.RawMessage("{}"),
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	_, err = db.Exec(`INSERT INTO academy_progress (id, user_id, exercise_id, status, score, attempts, feedback_json, started_at, completed_at, last_attempt_at, conversation_id, lab_instance_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.UserID, p.ExerciseID, p.Status, p.Score, p.Attempts, string(p.FeedbackJSON), p.StartedAt, p.CompletedAt, p.LastAttemptAt, nullIfEmpty(p.ConversationID), nullIfEmpty(p.LabInstanceID), p.CreatedAt, p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (db *DB) UpdateProgress(p *Progress) (*Progress, error) {
	p.UpdatedAt = time.Now().UTC()
	if p.FeedbackJSON == nil {
		p.FeedbackJSON = json.RawMessage("{}")
	}
	_, err := db.Exec(`UPDATE academy_progress SET status=?, score=?, attempts=?, feedback_json=?, started_at=?, completed_at=?, last_attempt_at=?, conversation_id=?, lab_instance_id=?, updated_at=? WHERE id=?`,
		p.Status, p.Score, p.Attempts, string(p.FeedbackJSON), p.StartedAt, p.CompletedAt, p.LastAttemptAt, nullIfEmpty(p.ConversationID), nullIfEmpty(p.LabInstanceID), p.UpdatedAt, p.ID)
	if err != nil {
		return nil, err
	}
	return db.GetProgress(p.ID)
}

func (db *DB) GetProgress(id string) (*Progress, error) {
	p, err := scanProgress(db.QueryRow(`SELECT `+progressColumns+` FROM academy_progress WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrProgressNotFound
	}
	return p, err
}

func (db *DB) ListProgressByUser(userID string) ([]*Progress, error) {
	rows, err := db.Query(`SELECT `+progressColumns+` FROM academy_progress WHERE user_id = ? ORDER BY updated_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Progress{}
	for rows.Next() {
		p, err := scanProgress(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (db *DB) ListProgressByCourse(userID, courseID string) ([]*Progress, error) {
	rows, err := db.Query(`SELECT `+progressColumns+` FROM academy_progress p
		JOIN academy_exercises e ON p.exercise_id = e.id
		JOIN academy_lessons l ON e.lesson_id = l.id
		WHERE p.user_id = ? AND l.course_id = ?
		ORDER BY l.sort_order, e.sort_order`, userID, courseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Progress{}
	for rows.Next() {
		p, err := scanProgress(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ---- Exercise Executions ----

type ExerciseExecution struct {
	ID             string          `json:"id"`
	ProgressID     string          `json:"progress_id"`
	UserID         string          `json:"user_id"`
	ExerciseID     string          `json:"exercise_id"`
	AttemptNumber  int             `json:"attempt_number"`
	ToolName       string          `json:"tool_name"`
	Command        string          `json:"command"`
	ArgumentsJSON  json.RawMessage `json:"arguments_json"`
	Output         string          `json:"output"`
	ExitCode       *int            `json:"exit_code"`
	DurationMs     int             `json:"duration_ms"`
	EvaluationJSON json.RawMessage `json:"evaluation_json"`
	LabInstanceID  string          `json:"lab_instance_id,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

const exerciseExecutionColumns = `id, progress_id, user_id, exercise_id, attempt_number, tool_name, command, arguments_json, output, exit_code, duration_ms, evaluation_json, COALESCE(lab_instance_id, ''), created_at`

func scanExerciseExecution(r rowScanner) (*ExerciseExecution, error) {
	ee := &ExerciseExecution{}
	var args, eval string
	if err := r.Scan(&ee.ID, &ee.ProgressID, &ee.UserID, &ee.ExerciseID, &ee.AttemptNumber, &ee.ToolName, &ee.Command, &args, &ee.Output, &ee.ExitCode, &ee.DurationMs, &eval, &ee.LabInstanceID, &ee.CreatedAt); err != nil {
		return nil, err
	}
	ee.ArgumentsJSON = json.RawMessage(args)
	ee.EvaluationJSON = json.RawMessage(eval)
	return ee, nil
}

func (db *DB) CreateExerciseExecution(ee *ExerciseExecution) (*ExerciseExecution, error) {
	if ee.ProgressID == "" {
		return nil, errors.New("progress_id is required")
	}
	ee.ArgumentsJSON = defaultJSONObject(ee.ArgumentsJSON)
	ee.EvaluationJSON = defaultJSONObject(ee.EvaluationJSON)
	ee.ID = uuid.New().String()
	ee.CreatedAt = time.Now().UTC()
	_, err := db.Exec(`INSERT INTO academy_exercise_executions (id, progress_id, user_id, exercise_id, attempt_number, tool_name, command, arguments_json, output, exit_code, duration_ms, evaluation_json, lab_instance_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ee.ID, ee.ProgressID, ee.UserID, ee.ExerciseID, ee.AttemptNumber, ee.ToolName, ee.Command, string(ee.ArgumentsJSON), ee.Output, ee.ExitCode, ee.DurationMs, string(ee.EvaluationJSON), nullIfEmpty(ee.LabInstanceID), ee.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("failed to record execution: %w", err)
	}
	return ee, nil
}

func (db *DB) ListExerciseExecutions(progressID string) ([]*ExerciseExecution, error) {
	rows, err := db.Query(`SELECT `+exerciseExecutionColumns+` FROM academy_exercise_executions WHERE progress_id = ? ORDER BY created_at`, progressID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ExerciseExecution{}
	for rows.Next() {
		ee, err := scanExerciseExecution(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ee)
	}
	return out, rows.Err()
}

// ---- Competencies ----

type Competency struct {
	ID                 string     `json:"id"`
	UserID             string     `json:"user_id"`
	SkillArea          string     `json:"skill_area"`
	SkillName          string     `json:"skill_name"`
	Level              string     `json:"level"`
	EvidenceCount      int        `json:"evidence_count"`
	LastDemonstratedAt *time.Time `json:"last_demonstrated_at"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

const competencyColumns = `id, user_id, skill_area, skill_name, level, evidence_count, last_demonstrated_at, created_at, updated_at`

func scanCompetency(r rowScanner) (*Competency, error) {
	c := &Competency{}
	if err := r.Scan(&c.ID, &c.UserID, &c.SkillArea, &c.SkillName, &c.Level, &c.EvidenceCount, &c.LastDemonstratedAt, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	return c, nil
}

func (db *DB) UpsertCompetency(c *Competency) (*Competency, error) {
	if c.UserID == "" || c.SkillArea == "" || c.SkillName == "" {
		return nil, errors.New("user_id, skill_area and skill_name are required")
	}
	now := time.Now().UTC()
	c.UpdatedAt = now
	if c.LastDemonstratedAt == nil {
		c.LastDemonstratedAt = &now
	}
	existing := &Competency{}
	err := db.QueryRow(`SELECT `+competencyColumns+` FROM academy_competencies WHERE user_id = ? AND skill_area = ? AND skill_name = ?`, c.UserID, c.SkillArea, c.SkillName).Scan(&existing.ID, &existing.UserID, &existing.SkillArea, &existing.SkillName, &existing.Level, &existing.EvidenceCount, &existing.LastDemonstratedAt, &existing.CreatedAt, &existing.UpdatedAt)
	if err == nil {
		_, err = db.Exec(`UPDATE academy_competencies SET level=?, evidence_count=?, last_demonstrated_at=?, updated_at=? WHERE id=?`, c.Level, c.EvidenceCount, c.LastDemonstratedAt, c.UpdatedAt, existing.ID)
		if err != nil {
			return nil, err
		}
		c.ID = existing.ID
		c.CreatedAt = existing.CreatedAt
		return c, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	c.ID = uuid.New().String()
	c.CreatedAt = now
	if c.Level == "" {
		c.Level = "novice"
	}
	_, err = db.Exec(`INSERT INTO academy_competencies (id, user_id, skill_area, skill_name, level, evidence_count, last_demonstrated_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.UserID, c.SkillArea, c.SkillName, c.Level, c.EvidenceCount, c.LastDemonstratedAt, c.CreatedAt, c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (db *DB) GetOrCreateCompetency(userID, skillArea, skillName string) (*Competency, error) {
	c := &Competency{}
	err := db.QueryRow(`SELECT `+competencyColumns+` FROM academy_competencies WHERE user_id = ? AND skill_area = ? AND skill_name = ?`, userID, skillArea, skillName).Scan(&c.ID, &c.UserID, &c.SkillArea, &c.SkillName, &c.Level, &c.EvidenceCount, &c.LastDemonstratedAt, &c.CreatedAt, &c.UpdatedAt)
	if err == nil {
		return c, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return db.UpsertCompetency(&Competency{
		UserID:    userID,
		SkillArea: skillArea,
		SkillName: skillName,
		Level:     "novice",
	})
}

func (db *DB) ListCompetencies(userID string) ([]*Competency, error) {
	rows, err := db.Query(`SELECT `+competencyColumns+` FROM academy_competencies WHERE user_id = ? ORDER BY skill_area, skill_name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Competency{}
	for rows.Next() {
		c, err := scanCompetency(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---- Assessments ----

type Assessment struct {
	ID             string          `json:"id"`
	UserID         string          `json:"user_id"`
	CourseID       string          `json:"course_id,omitempty"`
	Title          string          `json:"title"`
	AssessmentType string          `json:"assessment_type"`
	Status         string          `json:"status"`
	MaxScore       int             `json:"max_score"`
	Score          int             `json:"score"`
	PassingScore   int             `json:"passing_score"`
	TimeLimitMin   int             `json:"time_limit_minutes"`
	ObjectivesJSON json.RawMessage `json:"objectives_json"`
	EvaluationJSON json.RawMessage `json:"evaluation_json"`
	EvaluatorNotes string          `json:"evaluator_notes"`
	StartedAt      *time.Time      `json:"started_at"`
	SubmittedAt    *time.Time      `json:"submitted_at"`
	EvaluatedAt    *time.Time      `json:"evaluated_at"`
	ConversationID string          `json:"conversation_id,omitempty"`
	LabInstanceID  string          `json:"lab_instance_id,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

const assessmentColumns = `id, user_id, COALESCE(course_id, ''), title, assessment_type, status, max_score, score, passing_score, time_limit_minutes, objectives_json, evaluation_json, evaluator_notes, started_at, submitted_at, evaluated_at, COALESCE(conversation_id, ''), COALESCE(lab_instance_id, ''), created_at, updated_at`

func scanAssessment(r rowScanner) (*Assessment, error) {
	a := &Assessment{}
	var objectives, evaluation string
	if err := r.Scan(&a.ID, &a.UserID, &a.CourseID, &a.Title, &a.AssessmentType, &a.Status, &a.MaxScore, &a.Score, &a.PassingScore, &a.TimeLimitMin, &objectives, &evaluation, &a.EvaluatorNotes, &a.StartedAt, &a.SubmittedAt, &a.EvaluatedAt, &a.ConversationID, &a.LabInstanceID, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, err
	}
	a.ObjectivesJSON = json.RawMessage(objectives)
	a.EvaluationJSON = json.RawMessage(evaluation)
	return a, nil
}

func (db *DB) CreateAssessment(a *Assessment) (*Assessment, error) {
	a.Title = strings.TrimSpace(a.Title)
	if a.Title == "" {
		return nil, errors.New("title is required")
	}
	if a.UserID == "" {
		return nil, errors.New("user_id is required")
	}
	if a.AssessmentType == "" {
		a.AssessmentType = "practical"
	}
	if a.Status == "" {
		a.Status = AssessmentPending
	}
	if a.MaxScore == 0 {
		a.MaxScore = 100
	}
	if a.PassingScore == 0 {
		a.PassingScore = 70
	}
	a.ObjectivesJSON = defaultJSONArray(a.ObjectivesJSON)
	a.EvaluationJSON = defaultJSONObject(a.EvaluationJSON)
	a.ID = uuid.New().String()
	a.CreatedAt = time.Now().UTC()
	a.UpdatedAt = a.CreatedAt
	_, err := db.Exec(`INSERT INTO academy_assessments (id, user_id, course_id, title, assessment_type, status, max_score, score, passing_score, time_limit_minutes, objectives_json, evaluation_json, evaluator_notes, started_at, submitted_at, evaluated_at, conversation_id, lab_instance_id, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.UserID, nullIfEmpty(a.CourseID), a.Title, a.AssessmentType, a.Status, a.MaxScore, a.Score, a.PassingScore, a.TimeLimitMin, string(a.ObjectivesJSON), string(a.EvaluationJSON), a.EvaluatorNotes, a.StartedAt, a.SubmittedAt, a.EvaluatedAt, nullIfEmpty(a.ConversationID), nullIfEmpty(a.LabInstanceID), a.CreatedAt, a.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("failed to create assessment: %w", err)
	}
	return a, nil
}

func (db *DB) GetAssessment(id string) (*Assessment, error) {
	a, err := scanAssessment(db.QueryRow(`SELECT `+assessmentColumns+` FROM academy_assessments WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAssessmentNotFound
	}
	return a, err
}

func (db *DB) ListAssessments(userID string) ([]*Assessment, error) {
	rows, err := db.Query(`SELECT `+assessmentColumns+` FROM academy_assessments WHERE user_id = ? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Assessment{}
	for rows.Next() {
		a, err := scanAssessment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (db *DB) UpdateAssessment(a *Assessment) (*Assessment, error) {
	a.UpdatedAt = time.Now().UTC()
	a.ObjectivesJSON = defaultJSONArray(a.ObjectivesJSON)
	a.EvaluationJSON = defaultJSONObject(a.EvaluationJSON)
	res, err := db.Exec(`UPDATE academy_assessments SET status=?, score=?, evaluation_json=?, evaluator_notes=?, started_at=?, submitted_at=?, evaluated_at=?, conversation_id=?, lab_instance_id=?, updated_at=? WHERE id=?`,
		a.Status, a.Score, string(a.EvaluationJSON), a.EvaluatorNotes, a.StartedAt, a.SubmittedAt, a.EvaluatedAt, nullIfEmpty(a.ConversationID), nullIfEmpty(a.LabInstanceID), a.UpdatedAt, a.ID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrAssessmentNotFound
	}
	return db.GetAssessment(a.ID)
}

// ---- Dashboard Stats ----

type AcademyStats struct {
	TotalPaths          int `json:"total_paths"`
	TotalCourses        int `json:"total_courses"`
	TotalExercises      int `json:"total_exercises"`
	CompletedExercises  int `json:"completed_exercises"`
	InProgressExercises int `json:"in_progress_exercises"`
	TotalPoints         int `json:"total_points"`
	ActiveLabs          int `json:"active_labs"`
	Competencies        int `json:"competencies"`
}

func (db *DB) GetAcademyStats(userID string) (*AcademyStats, error) {
	s := &AcademyStats{}
	db.QueryRow(`SELECT COUNT(*) FROM academy_learning_paths WHERE published = 1`).Scan(&s.TotalPaths)
	db.QueryRow(`SELECT COUNT(*) FROM academy_courses WHERE published = 1`).Scan(&s.TotalCourses)
	db.QueryRow(`SELECT COUNT(*) FROM academy_exercises`).Scan(&s.TotalExercises)
	db.QueryRow(`SELECT COUNT(*) FROM academy_progress WHERE user_id = ? AND status = ?`, userID, ProgressCompleted).Scan(&s.CompletedExercises)
	db.QueryRow(`SELECT COUNT(*) FROM academy_progress WHERE user_id = ? AND status = ?`, userID, ProgressInProgress).Scan(&s.InProgressExercises)
	db.QueryRow(`SELECT COALESCE(SUM(score), 0) FROM academy_progress WHERE user_id = ?`, userID).Scan(&s.TotalPoints)
	db.QueryRow(`SELECT COUNT(*) FROM academy_lab_instances WHERE user_id = ? AND status = ?`, userID, LabRunning).Scan(&s.ActiveLabs)
	db.QueryRow(`SELECT COUNT(*) FROM academy_competencies WHERE user_id = ?`, userID).Scan(&s.Competencies)
	return s, nil
}

// ---- Attempts ----

const (
	AttemptInProgress = "in_progress"
	AttemptSubmitted  = "submitted"
	AttemptEvaluating = "evaluating"
	AttemptPassed     = "passed"
	AttemptFailed     = "failed"
	AttemptExpired    = "expired"
	AttemptAbandoned  = "abandoned"
)

var ErrAttemptNotFound = errors.New("attempt not found")

type Attempt struct {
	ID             string          `json:"id"`
	UserID         string          `json:"user_id"`
	ExerciseID     string          `json:"exercise_id"`
	ProgressID     string          `json:"progress_id"`
	AttemptNumber  int             `json:"attempt_number"`
	Status         string          `json:"status"`
	Answer         string          `json:"answer"`
	Notes          string          `json:"notes"`
	Score          int             `json:"score"`
	EvaluationJSON json.RawMessage `json:"evaluation_json"`
	Feedback       string          `json:"feedback"`
	ConversationID string          `json:"conversation_id,omitempty"`
	LabInstanceID  string          `json:"lab_instance_id,omitempty"`
	HintsRevealed  int             `json:"hints_revealed"`
	StartedAt      time.Time       `json:"started_at"`
	SubmittedAt    *time.Time      `json:"submitted_at"`
	EvaluatedAt    *time.Time      `json:"evaluated_at"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

const attemptColumns = `id, user_id, exercise_id, progress_id, attempt_number, status, answer, notes, score, evaluation_json, feedback, COALESCE(conversation_id, ''), COALESCE(lab_instance_id, ''), COALESCE(hints_revealed, 0), started_at, submitted_at, evaluated_at, created_at, updated_at`

func scanAttempt(r rowScanner) (*Attempt, error) {
	a := &Attempt{}
	var evalJSON string
	if err := r.Scan(&a.ID, &a.UserID, &a.ExerciseID, &a.ProgressID, &a.AttemptNumber, &a.Status, &a.Answer, &a.Notes, &a.Score, &evalJSON, &a.Feedback, &a.ConversationID, &a.LabInstanceID, &a.HintsRevealed, &a.StartedAt, &a.SubmittedAt, &a.EvaluatedAt, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return nil, err
	}
	a.EvaluationJSON = json.RawMessage(evalJSON)
	return a, nil
}

func (db *DB) CreateAttempt(userID, exerciseID string) (*Attempt, error) {
	progress, err := db.GetOrCreateProgress(userID, exerciseID)
	if err != nil {
		return nil, fmt.Errorf("get or create progress: %w", err)
	}

	// Check max attempts
	exercise, err := db.GetExercise(exerciseID)
	if err != nil {
		return nil, err
	}
	if exercise.MaxAttempts > 0 && progress.TotalAttempts >= exercise.MaxAttempts {
		return nil, fmt.Errorf("maximum attempts (%d) reached", exercise.MaxAttempts)
	}

	// Check for an existing in-progress attempt
	existing, err := db.GetActiveAttemptForExercise(userID, exerciseID)
	if err == nil && existing != nil {
		return existing, nil
	}

	now := time.Now().UTC()
	a := &Attempt{
		ID:             uuid.New().String(),
		UserID:         userID,
		ExerciseID:     exerciseID,
		ProgressID:     progress.ID,
		AttemptNumber:  progress.TotalAttempts + 1,
		Status:         AttemptInProgress,
		EvaluationJSON: json.RawMessage("{}"),
		StartedAt:      now,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	_, err = db.Exec(`INSERT INTO academy_attempts (id, user_id, exercise_id, progress_id, attempt_number, status, answer, notes, score, evaluation_json, feedback, conversation_id, lab_instance_id, started_at, submitted_at, evaluated_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.UserID, a.ExerciseID, a.ProgressID, a.AttemptNumber, a.Status, a.Answer, a.Notes, a.Score, string(a.EvaluationJSON), a.Feedback, nullIfEmpty(a.ConversationID), nullIfEmpty(a.LabInstanceID), a.StartedAt, a.SubmittedAt, a.EvaluatedAt, a.CreatedAt, a.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("insert attempt: %w", err)
	}

	// Update progress
	progress.TotalAttempts++
	progress.Status = ProgressInProgress
	progress.StartedAt = &now
	progress.LastAttemptAt = &now
	progress.LastAttemptID = a.ID
	progress.UpdatedAt = now
	_, err = db.Exec(`UPDATE academy_progress SET status=?, attempts=?, total_attempts=?, started_at=?, last_attempt_at=?, last_attempt_id=?, updated_at=? WHERE id=?`,
		progress.Status, progress.TotalAttempts, progress.TotalAttempts, progress.StartedAt, progress.LastAttemptAt, a.ID, progress.UpdatedAt, progress.ID)
	if err != nil {
		return nil, fmt.Errorf("update progress: %w", err)
	}

	return a, nil
}

func (db *DB) GetAttempt(id string) (*Attempt, error) {
	a, err := scanAttempt(db.QueryRow(`SELECT `+attemptColumns+` FROM academy_attempts WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAttemptNotFound
	}
	return a, err
}

func (db *DB) GetActiveAttemptForExercise(userID, exerciseID string) (*Attempt, error) {
	a, err := scanAttempt(db.QueryRow(`SELECT `+attemptColumns+` FROM academy_attempts WHERE user_id = ? AND exercise_id = ? AND status = ? ORDER BY attempt_number DESC LIMIT 1`, userID, exerciseID, AttemptInProgress))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAttemptNotFound
	}
	return a, err
}

func (db *DB) GetActiveAttemptByConversation(conversationID string) (*Attempt, error) {
	if conversationID == "" {
		return nil, ErrAttemptNotFound
	}
	a, err := scanAttempt(db.QueryRow(`SELECT `+attemptColumns+` FROM academy_attempts WHERE conversation_id = ? AND status = ? LIMIT 1`, conversationID, AttemptInProgress))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAttemptNotFound
	}
	return a, err
}

func (db *DB) ListAttempts(userID, exerciseID string) ([]*Attempt, error) {
	rows, err := db.Query(`SELECT `+attemptColumns+` FROM academy_attempts WHERE user_id = ? AND exercise_id = ? ORDER BY attempt_number DESC`, userID, exerciseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Attempt{}
	for rows.Next() {
		a, err := scanAttempt(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (db *DB) UpdateAttempt(a *Attempt) (*Attempt, error) {
	a.UpdatedAt = time.Now().UTC()
	if a.EvaluationJSON == nil {
		a.EvaluationJSON = json.RawMessage("{}")
	}
	_, err := db.Exec(`UPDATE academy_attempts SET status=?, answer=?, notes=?, score=?, evaluation_json=?, feedback=?, conversation_id=?, lab_instance_id=?, hints_revealed=?, submitted_at=?, evaluated_at=?, updated_at=? WHERE id=?`,
		a.Status, a.Answer, a.Notes, a.Score, string(a.EvaluationJSON), a.Feedback, nullIfEmpty(a.ConversationID), nullIfEmpty(a.LabInstanceID), a.HintsRevealed, a.SubmittedAt, a.EvaluatedAt, a.UpdatedAt, a.ID)
	if err != nil {
		return nil, err
	}
	return db.GetAttempt(a.ID)
}

func (db *DB) LinkAttemptExecution(attemptID, toolExecutionID, relevance string) error {
	if relevance == "" {
		relevance = "direct"
	}
	_, err := db.Exec(`INSERT OR IGNORE INTO academy_attempt_execution_associations (attempt_id, tool_execution_id, relevance) VALUES (?, ?, ?)`, attemptID, toolExecutionID, relevance)
	return err
}

func (db *DB) LinkAttemptEvidence(attemptID, evidenceID string) error {
	_, err := db.Exec(`INSERT OR IGNORE INTO academy_attempt_evidence_occurrences (attempt_id, evidence_id) VALUES (?, ?)`, attemptID, evidenceID)
	return err
}

// ---- Evaluators ----

type Evaluator struct {
	ID            string          `json:"id"`
	ExerciseID    string          `json:"exercise_id"`
	EvaluatorType string          `json:"evaluator_type"`
	ConfigJSON    json.RawMessage `json:"config_json"`
	Weight        float64         `json:"weight"`
	CreatedAt     time.Time       `json:"created_at"`
}

func (db *DB) ListEvaluators(exerciseID string) ([]*Evaluator, error) {
	rows, err := db.Query(`SELECT id, exercise_id, evaluator_type, config_json, weight, created_at FROM academy_evaluators WHERE exercise_id = ? ORDER BY weight DESC`, exerciseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Evaluator{}
	for rows.Next() {
		ev := &Evaluator{}
		var cfg string
		if err := rows.Scan(&ev.ID, &ev.ExerciseID, &ev.EvaluatorType, &cfg, &ev.Weight, &ev.CreatedAt); err != nil {
			return nil, err
		}
		ev.ConfigJSON = json.RawMessage(cfg)
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (db *DB) CreateEvaluator(ev *Evaluator) (*Evaluator, error) {
	ev.ID = uuid.New().String()
	ev.CreatedAt = time.Now().UTC()
	if ev.ConfigJSON == nil {
		ev.ConfigJSON = json.RawMessage("{}")
	}
	_, err := db.Exec(`INSERT INTO academy_evaluators (id, exercise_id, evaluator_type, config_json, weight, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		ev.ID, ev.ExerciseID, ev.EvaluatorType, string(ev.ConfigJSON), ev.Weight, ev.CreatedAt)
	if err != nil {
		return nil, err
	}
	return ev, nil
}

// ---- Enrollment/Progress with titles ----

type EnrollmentWithTitle struct {
	Enrollment
	LearningPathTitle string `json:"learning_path_title"`
}

func (db *DB) ListEnrollmentsWithTitles(userID string) ([]*EnrollmentWithTitle, error) {
	rows, err := db.Query(`SELECT e.id, e.user_id, e.learning_path_id, e.status, e.enrolled_at, e.completed_at, e.updated_at, COALESCE(lp.title, '') FROM academy_enrollments e LEFT JOIN academy_learning_paths lp ON e.learning_path_id = lp.id WHERE e.user_id = ? ORDER BY e.enrolled_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*EnrollmentWithTitle{}
	for rows.Next() {
		et := &EnrollmentWithTitle{}
		if err := rows.Scan(&et.ID, &et.UserID, &et.LearningPathID, &et.Status, &et.EnrolledAt, &et.CompletedAt, &et.UpdatedAt, &et.LearningPathTitle); err != nil {
			return nil, err
		}
		out = append(out, et)
	}
	return out, rows.Err()
}

type ProgressWithTitle struct {
	Progress
	ExerciseTitle string `json:"exercise_title"`
}

func (db *DB) ListProgressWithTitles(userID string) ([]*ProgressWithTitle, error) {
	rows, err := db.Query(`SELECT p.id, p.user_id, p.exercise_id, p.status, p.score, p.attempts, p.feedback_json, p.started_at, p.completed_at, p.last_attempt_at, COALESCE(p.conversation_id, ''), COALESCE(p.lab_instance_id, ''), COALESCE(p.best_score, 0), COALESCE(p.total_attempts, 0), COALESCE(p.last_attempt_id, ''), p.created_at, p.updated_at, COALESCE(ex.title, '') FROM academy_progress p LEFT JOIN academy_exercises ex ON p.exercise_id = ex.id WHERE p.user_id = ? ORDER BY p.updated_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ProgressWithTitle{}
	for rows.Next() {
		pt := &ProgressWithTitle{}
		var feedback string
		if err := rows.Scan(&pt.ID, &pt.UserID, &pt.ExerciseID, &pt.Status, &pt.Score, &pt.Attempts, &feedback, &pt.StartedAt, &pt.CompletedAt, &pt.LastAttemptAt, &pt.ConversationID, &pt.LabInstanceID, &pt.BestScore, &pt.TotalAttempts, &pt.LastAttemptID, &pt.CreatedAt, &pt.UpdatedAt, &pt.ExerciseTitle); err != nil {
			return nil, err
		}
		pt.FeedbackJSON = json.RawMessage(feedback)
		out = append(out, pt)
	}
	return out, rows.Err()
}

// AcademyConversationContext holds the full academy state for a learning conversation.
type AcademyConversationContext struct {
	Attempt      *Attempt
	Exercise     *Exercise
	LessonTitle  string
	CourseTitle  string
	PathTitle    string
	Competencies []*Competency
}

func (db *DB) GetAcademyContextForConversation(conversationID string) (*AcademyConversationContext, error) {
	if conversationID == "" {
		return nil, nil
	}
	attempt, err := db.GetActiveAttemptByConversation(conversationID)
	if err != nil {
		return nil, nil
	}
	exercise, err := db.GetExercise(attempt.ExerciseID)
	if err != nil {
		return nil, nil
	}

	ctx := &AcademyConversationContext{
		Attempt:  attempt,
		Exercise: exercise,
	}

	// Walk up the hierarchy: exercise → lesson → course → path
	if exercise.LessonID != "" {
		lesson, err := db.GetLesson(exercise.LessonID)
		if err == nil && lesson != nil {
			ctx.LessonTitle = lesson.Title
			if lesson.CourseID != "" {
				course, err := db.GetCourse(lesson.CourseID)
				if err == nil && course != nil {
					ctx.CourseTitle = course.Title
					if course.LearningPathID != "" {
						path, err := db.GetLearningPath(course.LearningPathID)
						if err == nil && path != nil {
							ctx.PathTitle = path.Title
						}
					}
				}
			}
		}
	}

	ctx.Competencies, _ = db.ListCompetencies(attempt.UserID)
	return ctx, nil
}

// ---- Exercise-Lab linking ----

func (db *DB) LinkExerciseLab(exerciseID, labID string) error {
	_, err := db.Exec(`INSERT OR IGNORE INTO academy_exercise_labs (exercise_id, lab_id) VALUES (?, ?)`, exerciseID, labID)
	return err
}

func (db *DB) UnlinkExerciseLab(exerciseID, labID string) error {
	_, err := db.Exec(`DELETE FROM academy_exercise_labs WHERE exercise_id = ? AND lab_id = ?`, exerciseID, labID)
	return err
}

func (db *DB) ListLabsForExercise(exerciseID string) ([]*Lab, error) {
	rows, err := db.Query(`SELECT `+labColumns+` FROM academy_labs WHERE id IN (SELECT lab_id FROM academy_exercise_labs WHERE exercise_id = ?)`, exerciseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Lab{}
	for rows.Next() {
		lb, err := scanLab(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, lb)
	}
	return out, rows.Err()
}

// ---- Academy Evidence (lightweight, no engagement dependency) ----

// InsertAcademyEvidence stores tool output as evidence for an academy attempt.
func (db *DB) InsertAcademyEvidence(id, attemptID, sourceTool, content, sha256Hash string, sizeBytes int64, storagePath string, createdAt time.Time) error {
	_, err := db.Exec(`INSERT INTO academy_attempt_capture_journals (id, attempt_id, source_tool, content, sha256, size_bytes, storage_path, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, attemptID, sourceTool, content, sha256Hash, sizeBytes, storagePath, createdAt)
	return err
}

// AcademyEvidence is a lightweight evidence record for academy exercises.
type AcademyEvidence struct {
	ID          string    `json:"id"`
	AttemptID   string    `json:"attempt_id"`
	SourceTool  string    `json:"source_tool"`
	Content     string    `json:"content"`
	SHA256      string    `json:"sha256"`
	SizeBytes   int64     `json:"size_bytes"`
	StoragePath string    `json:"storage_path"`
	CreatedAt   time.Time `json:"created_at"`
}

// GetAttemptEvidenceContent returns all evidence content for an attempt.
func (db *DB) GetAttemptEvidenceContent(attemptID string) ([]*AcademyEvidence, error) {
	rows, err := db.Query(`SELECT id, attempt_id, source_tool, content, sha256, size_bytes, storage_path, created_at
		FROM academy_attempt_capture_journals WHERE attempt_id = ? ORDER BY created_at`, attemptID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AcademyEvidence
	for rows.Next() {
		e := &AcademyEvidence{}
		if err := rows.Scan(&e.ID, &e.AttemptID, &e.SourceTool, &e.Content, &e.SHA256, &e.SizeBytes, &e.StoragePath, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// GetLabInstanceForAttempt returns the lab instance linked to an attempt.
func (db *DB) GetLabInstanceForAttempt(attemptID string) (*LabInstance, error) {
	row := db.QueryRow(`SELECT `+labInstanceColumns+` FROM academy_lab_instances WHERE id = (SELECT lab_instance_id FROM academy_attempts WHERE id = ? AND lab_instance_id IS NOT NULL AND lab_instance_id != '')`, attemptID)
	return scanLabInstance(row)
}
