package handler

import (
	"errors"
	"net/http"
	"strings"

	"veritysec/internal/audit"
	"veritysec/internal/database"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

type AcademyHandler struct {
	db     *database.DB
	logger *zap.Logger
	audit  *audit.Service
}

func NewAcademyHandler(db *database.DB, logger *zap.Logger) *AcademyHandler {
	return &AcademyHandler{db: db, logger: logger}
}

func (h *AcademyHandler) SetAudit(s *audit.Service) { h.audit = s }

func (h *AcademyHandler) record(c *gin.Context, action, message, resourceType, resourceID string) {
	if h.audit != nil {
		h.audit.RecordOK(c, "academy", action, message, resourceType, resourceID, nil)
	}
}

func (h *AcademyHandler) writeErr(c *gin.Context, err error) {
	switch {
	case errors.Is(err, database.ErrLearningPathNotFound),
		errors.Is(err, database.ErrCourseNotFound),
		errors.Is(err, database.ErrLessonNotFound),
		errors.Is(err, database.ErrExerciseNotFound),
		errors.Is(err, database.ErrLabNotFound),
		errors.Is(err, database.ErrLabInstanceNotFound),
		errors.Is(err, database.ErrEnrollmentNotFound),
		errors.Is(err, database.ErrProgressNotFound),
		errors.Is(err, database.ErrAssessmentNotFound),
		errors.Is(err, database.ErrCompetencyNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
	case errors.Is(err, database.ErrAlreadyEnrolled):
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
	default:
		h.logger.Error("academy request failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "internal error"})
	}
}

func sessionUserID(c *gin.Context) string {
	s, ok := security.CurrentSession(c)
	if !ok {
		return ""
	}
	return s.UserID
}

// ---- Learning Paths ----

func (h *AcademyHandler) ListLearningPaths(c *gin.Context) {
	publishedOnly := c.Query("published") != "false"
	paths, err := h.db.ListLearningPaths(publishedOnly)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"learning_paths": paths, "total": len(paths)})
}

func (h *AcademyHandler) GetLearningPath(c *gin.Context) {
	id := c.Param("id")
	lp, err := h.db.GetLearningPath(id)
	if err != nil {
		if errors.Is(err, database.ErrLearningPathNotFound) {
			lp, err = h.db.GetLearningPathBySlug(id)
		}
		if err != nil {
			h.writeErr(c, err)
			return
		}
	}
	courses, _ := h.db.ListCourses(lp.ID, true)
	c.JSON(http.StatusOK, gin.H{"learning_path": lp, "courses": courses})
}

func (h *AcademyHandler) CreateLearningPath(c *gin.Context) {
	var lp database.LearningPath
	if err := c.ShouldBindJSON(&lp); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	created, err := h.db.CreateLearningPath(&lp)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.record(c, "create", "Create learning path", "learning_path", created.ID)
	c.JSON(http.StatusOK, created)
}

func (h *AcademyHandler) UpdateLearningPath(c *gin.Context) {
	var lp database.LearningPath
	if err := c.ShouldBindJSON(&lp); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updated, err := h.db.UpdateLearningPath(c.Param("id"), &lp)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	h.record(c, "update", "Update learning path", "learning_path", updated.ID)
	c.JSON(http.StatusOK, updated)
}

func (h *AcademyHandler) DeleteLearningPath(c *gin.Context) {
	id := c.Param("id")
	if err := h.db.DeleteLearningPath(id); err != nil {
		h.writeErr(c, err)
		return
	}
	h.record(c, "delete", "Delete learning path", "learning_path", id)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

// ---- Courses ----

func (h *AcademyHandler) ListCourses(c *gin.Context) {
	pathID := c.Param("id")
	publishedOnly := c.Query("published") != "false"
	courses, err := h.db.ListCourses(pathID, publishedOnly)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"courses": courses, "total": len(courses)})
}

func (h *AcademyHandler) GetCourse(c *gin.Context) {
	course, err := h.db.GetCourse(c.Param("id"))
	if err != nil {
		h.writeErr(c, err)
		return
	}
	lessons, _ := h.db.ListLessons(course.ID, true)
	c.JSON(http.StatusOK, gin.H{"course": course, "lessons": lessons})
}

func (h *AcademyHandler) CreateCourse(c *gin.Context) {
	var course database.Course
	if err := c.ShouldBindJSON(&course); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	course.LearningPathID = c.Param("id")
	created, err := h.db.CreateCourse(&course)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.record(c, "create", "Create course", "course", created.ID)
	c.JSON(http.StatusOK, created)
}

func (h *AcademyHandler) UpdateCourse(c *gin.Context) {
	var course database.Course
	if err := c.ShouldBindJSON(&course); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updated, err := h.db.UpdateCourse(c.Param("id"), &course)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	h.record(c, "update", "Update course", "course", updated.ID)
	c.JSON(http.StatusOK, updated)
}

func (h *AcademyHandler) DeleteCourse(c *gin.Context) {
	id := c.Param("id")
	if err := h.db.DeleteCourse(id); err != nil {
		h.writeErr(c, err)
		return
	}
	h.record(c, "delete", "Delete course", "course", id)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

// ---- Lessons ----

func (h *AcademyHandler) ListLessons(c *gin.Context) {
	courseID := c.Param("id")
	publishedOnly := c.Query("published") != "false"
	lessons, err := h.db.ListLessons(courseID, publishedOnly)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"lessons": lessons, "total": len(lessons)})
}

func (h *AcademyHandler) GetLesson(c *gin.Context) {
	lesson, err := h.db.GetLesson(c.Param("id"))
	if err != nil {
		h.writeErr(c, err)
		return
	}
	exercises, _ := h.db.ListExercises(lesson.ID)
	c.JSON(http.StatusOK, gin.H{"lesson": lesson, "exercises": exercises})
}

func (h *AcademyHandler) CreateLesson(c *gin.Context) {
	var lesson database.Lesson
	if err := c.ShouldBindJSON(&lesson); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	lesson.CourseID = c.Param("id")
	created, err := h.db.CreateLesson(&lesson)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.record(c, "create", "Create lesson", "lesson", created.ID)
	c.JSON(http.StatusOK, created)
}

func (h *AcademyHandler) UpdateLesson(c *gin.Context) {
	var lesson database.Lesson
	if err := c.ShouldBindJSON(&lesson); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updated, err := h.db.UpdateLesson(c.Param("id"), &lesson)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	h.record(c, "update", "Update lesson", "lesson", updated.ID)
	c.JSON(http.StatusOK, updated)
}

func (h *AcademyHandler) DeleteLesson(c *gin.Context) {
	id := c.Param("id")
	if err := h.db.DeleteLesson(id); err != nil {
		h.writeErr(c, err)
		return
	}
	h.record(c, "delete", "Delete lesson", "lesson", id)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

// ---- Exercises ----

func (h *AcademyHandler) ListExercises(c *gin.Context) {
	lessonID := c.Param("id")
	exercises, err := h.db.ListExercises(lessonID)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"exercises": exercises, "total": len(exercises)})
}

func (h *AcademyHandler) GetExercise(c *gin.Context) {
	exercise, err := h.db.GetExercise(c.Param("id"))
	if err != nil {
		h.writeErr(c, err)
		return
	}
	labs, _ := h.db.ListLabsForExercise(exercise.ID)
	userID := sessionUserID(c)
	var progress *database.Progress
	if userID != "" {
		progress, _ = h.db.GetOrCreateProgress(userID, exercise.ID)
	}
	c.JSON(http.StatusOK, gin.H{"exercise": exercise, "labs": labs, "progress": progress})
}

func (h *AcademyHandler) CreateExercise(c *gin.Context) {
	var exercise database.Exercise
	if err := c.ShouldBindJSON(&exercise); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	exercise.LessonID = c.Param("id")
	created, err := h.db.CreateExercise(&exercise)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.record(c, "create", "Create exercise", "exercise", created.ID)
	c.JSON(http.StatusOK, created)
}

func (h *AcademyHandler) UpdateExercise(c *gin.Context) {
	var exercise database.Exercise
	if err := c.ShouldBindJSON(&exercise); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updated, err := h.db.UpdateExercise(c.Param("id"), &exercise)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	h.record(c, "update", "Update exercise", "exercise", updated.ID)
	c.JSON(http.StatusOK, updated)
}

func (h *AcademyHandler) DeleteExercise(c *gin.Context) {
	id := c.Param("id")
	if err := h.db.DeleteExercise(id); err != nil {
		h.writeErr(c, err)
		return
	}
	h.record(c, "delete", "Delete exercise", "exercise", id)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

// ---- Labs ----

func (h *AcademyHandler) ListLabs(c *gin.Context) {
	publishedOnly := c.Query("published") != "false"
	labs, err := h.db.ListLabs(publishedOnly)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"labs": labs, "total": len(labs)})
}

func (h *AcademyHandler) GetLab(c *gin.Context) {
	lab, err := h.db.GetLab(c.Param("id"))
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, lab)
}

func (h *AcademyHandler) CreateLab(c *gin.Context) {
	var lab database.Lab
	if err := c.ShouldBindJSON(&lab); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	created, err := h.db.CreateLab(&lab)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.record(c, "create", "Create lab", "lab", created.ID)
	c.JSON(http.StatusOK, created)
}

func (h *AcademyHandler) UpdateLab(c *gin.Context) {
	var lab database.Lab
	if err := c.ShouldBindJSON(&lab); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updated, err := h.db.UpdateLab(c.Param("id"), &lab)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	h.record(c, "update", "Update lab", "lab", updated.ID)
	c.JSON(http.StatusOK, updated)
}

func (h *AcademyHandler) DeleteLab(c *gin.Context) {
	id := c.Param("id")
	if err := h.db.DeleteLab(id); err != nil {
		h.writeErr(c, err)
		return
	}
	h.record(c, "delete", "Delete lab", "lab", id)
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (h *AcademyHandler) LinkExerciseLab(c *gin.Context) {
	var req struct {
		LabID string `json:"lab_id" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := h.db.LinkExerciseLab(c.Param("id"), req.LabID); err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"linked": true})
}

func (h *AcademyHandler) UnlinkExerciseLab(c *gin.Context) {
	if err := h.db.UnlinkExerciseLab(c.Param("id"), c.Param("labId")); err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"unlinked": true})
}

// ---- Lab Instances ----

func (h *AcademyHandler) LaunchLabInstance(c *gin.Context) {
	var req struct {
		LabID string `json:"lab_id" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	userID := sessionUserID(c)
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	li := &database.LabInstance{
		LabID:  req.LabID,
		UserID: userID,
	}
	created, err := h.db.CreateLabInstance(li)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	h.record(c, "launch", "Launch lab instance", "lab_instance", created.ID)
	c.JSON(http.StatusOK, created)
}

func (h *AcademyHandler) ListLabInstances(c *gin.Context) {
	userID := sessionUserID(c)
	instances, err := h.db.ListLabInstances(userID)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"instances": instances, "total": len(instances)})
}

func (h *AcademyHandler) StopLabInstance(c *gin.Context) {
	id := c.Param("id")
	if err := h.db.StopLabInstance(id); err != nil {
		h.writeErr(c, err)
		return
	}
	h.record(c, "stop", "Stop lab instance", "lab_instance", id)
	c.JSON(http.StatusOK, gin.H{"stopped": true})
}

// ---- Enrollments ----

func (h *AcademyHandler) Enroll(c *gin.Context) {
	userID := sessionUserID(c)
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	pathID := c.Param("id")
	enrollment, err := h.db.CreateEnrollment(&database.Enrollment{
		UserID:         userID,
		LearningPathID: pathID,
	})
	if err != nil {
		if errors.Is(err, database.ErrAlreadyEnrolled) {
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
			return
		}
		h.writeErr(c, err)
		return
	}
	h.record(c, "enroll", "Enroll in learning path", "enrollment", enrollment.ID)
	c.JSON(http.StatusOK, enrollment)
}

func (h *AcademyHandler) ListEnrollments(c *gin.Context) {
	userID := sessionUserID(c)
	enrollments, err := h.db.ListEnrollments(userID)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"enrollments": enrollments, "total": len(enrollments)})
}

func (h *AcademyHandler) UpdateEnrollment(c *gin.Context) {
	var req struct {
		Status string `json:"status" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updated, err := h.db.UpdateEnrollmentStatus(c.Param("id"), req.Status)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, updated)
}

// ---- Progress ----

func (h *AcademyHandler) GetExerciseProgress(c *gin.Context) {
	userID := sessionUserID(c)
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	progress, err := h.db.GetOrCreateProgress(userID, c.Param("id"))
	if err != nil {
		h.writeErr(c, err)
		return
	}
	executions, _ := h.db.ListExerciseExecutions(progress.ID)
	c.JSON(http.StatusOK, gin.H{"progress": progress, "executions": executions})
}

func (h *AcademyHandler) StartExercise(c *gin.Context) {
	userID := sessionUserID(c)
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	progress, err := h.db.GetOrCreateProgress(userID, c.Param("id"))
	if err != nil {
		h.writeErr(c, err)
		return
	}
	if progress.Status == database.ProgressNotStarted {
		now := progress.UpdatedAt
		progress.Status = database.ProgressInProgress
		progress.StartedAt = &now
		progress.Attempts++
		progress, err = h.db.UpdateProgress(progress)
		if err != nil {
			h.writeErr(c, err)
			return
		}
	}
	c.JSON(http.StatusOK, progress)
}

func (h *AcademyHandler) SubmitExercise(c *gin.Context) {
	userID := sessionUserID(c)
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	var req struct {
		Status         string `json:"status"`
		Score          int    `json:"score"`
		ConversationID string `json:"conversation_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	progress, err := h.db.GetOrCreateProgress(userID, c.Param("id"))
	if err != nil {
		h.writeErr(c, err)
		return
	}
	if req.Status != "" {
		progress.Status = req.Status
	} else {
		progress.Status = database.ProgressCompleted
	}
	if req.Score > 0 {
		progress.Score = req.Score
	}
	if req.ConversationID != "" {
		progress.ConversationID = req.ConversationID
	}
	now := progress.UpdatedAt
	progress.LastAttemptAt = &now
	if progress.Status == database.ProgressCompleted || progress.Status == database.ProgressFailed {
		progress.CompletedAt = &now
	}
	progress, err = h.db.UpdateProgress(progress)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, progress)
}

func (h *AcademyHandler) RecordExecution(c *gin.Context) {
	userID := sessionUserID(c)
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	var ee database.ExerciseExecution
	if err := c.ShouldBindJSON(&ee); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	exerciseID := c.Param("id")
	progress, err := h.db.GetOrCreateProgress(userID, exerciseID)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	ee.ProgressID = progress.ID
	ee.UserID = userID
	ee.ExerciseID = exerciseID
	ee.AttemptNumber = progress.Attempts
	if ee.AttemptNumber == 0 {
		ee.AttemptNumber = 1
	}
	created, err := h.db.CreateExerciseExecution(&ee)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, created)
}

func (h *AcademyHandler) ListUserProgress(c *gin.Context) {
	userID := sessionUserID(c)
	courseID := strings.TrimSpace(c.Query("course_id"))
	var progress []*database.Progress
	var err error
	if courseID != "" {
		progress, err = h.db.ListProgressByCourse(userID, courseID)
	} else {
		progress, err = h.db.ListProgressByUser(userID)
	}
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"progress": progress, "total": len(progress)})
}

// ---- Competencies ----

func (h *AcademyHandler) ListCompetencies(c *gin.Context) {
	userID := sessionUserID(c)
	comps, err := h.db.ListCompetencies(userID)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"competencies": comps, "total": len(comps)})
}

func (h *AcademyHandler) UpsertCompetency(c *gin.Context) {
	userID := sessionUserID(c)
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	var comp database.Competency
	if err := c.ShouldBindJSON(&comp); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	comp.UserID = userID
	result, err := h.db.UpsertCompetency(&comp)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

// ---- Assessments ----

func (h *AcademyHandler) ListAssessments(c *gin.Context) {
	userID := sessionUserID(c)
	assessments, err := h.db.ListAssessments(userID)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"assessments": assessments, "total": len(assessments)})
}

func (h *AcademyHandler) GetAssessment(c *gin.Context) {
	a, err := h.db.GetAssessment(c.Param("id"))
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, a)
}

func (h *AcademyHandler) CreateAssessment(c *gin.Context) {
	userID := sessionUserID(c)
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	var a database.Assessment
	if err := c.ShouldBindJSON(&a); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	a.UserID = userID
	created, err := h.db.CreateAssessment(&a)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.record(c, "create", "Create assessment", "assessment", created.ID)
	c.JSON(http.StatusOK, created)
}

func (h *AcademyHandler) UpdateAssessment(c *gin.Context) {
	a, err := h.db.GetAssessment(c.Param("id"))
	if err != nil {
		h.writeErr(c, err)
		return
	}
	var req struct {
		Status         string `json:"status"`
		Score          int    `json:"score"`
		EvaluatorNotes string `json:"evaluator_notes"`
		ConversationID string `json:"conversation_id"`
		LabInstanceID  string `json:"lab_instance_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Status != "" {
		a.Status = req.Status
	}
	if req.Score > 0 {
		a.Score = req.Score
	}
	if req.EvaluatorNotes != "" {
		a.EvaluatorNotes = req.EvaluatorNotes
	}
	if req.ConversationID != "" {
		a.ConversationID = req.ConversationID
	}
	if req.LabInstanceID != "" {
		a.LabInstanceID = req.LabInstanceID
	}
	updated, err := h.db.UpdateAssessment(a)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	c.JSON(http.StatusOK, updated)
}

// ---- Dashboard ----

func (h *AcademyHandler) GetDashboard(c *gin.Context) {
	userID := sessionUserID(c)
	stats, err := h.db.GetAcademyStats(userID)
	if err != nil {
		h.writeErr(c, err)
		return
	}
	enrollments, _ := h.db.ListEnrollments(userID)
	comps, _ := h.db.ListCompetencies(userID)
	c.JSON(http.StatusOK, gin.H{
		"stats":        stats,
		"enrollments":  enrollments,
		"competencies": comps,
	})
}
