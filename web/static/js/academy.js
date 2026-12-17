(function () {
    'use strict';

    var currentTab = 'paths';
    var loaded = false;
    var navStack = [];
    var currentLesson = null; // { id, courseId, pathId }

    function api(method, path, body) {
        var opts = { method: method, headers: { 'Content-Type': 'application/json' } };
        var _stored = localStorage.getItem('veritysec-auth');
        var token = _stored ? (JSON.parse(_stored).token || null) : null;
        if (token) opts.headers['Authorization'] = 'Bearer ' + token;
        if (body) opts.body = JSON.stringify(body);
        return fetch('/api/academy' + path, opts).then(function (r) {
            if (!r.ok) return r.json().then(function (e) { throw new Error(e.error || r.statusText); });
            return r.json();
        });
    }

    function esc(s) {
        var d = document.createElement('div');
        d.textContent = s || '';
        return d.innerHTML;
    }

    function diffBadge(d) {
        var c = { beginner: '#22c55e', intermediate: '#f59e0b', advanced: '#ef4444', expert: '#a855f7' }[(d || '').toLowerCase()] || 'var(--text-muted)';
        return '<span style="display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600;background:' + c + '22;color:' + c + ';">' + esc(d || 'Unknown') + '</span>';
    }

    function statusBadge(s) {
        var c = { active: '#22c55e', completed: '#3b82f6', paused: '#f59e0b', in_progress: '#f59e0b', not_started: '#94a3b8', failed: '#ef4444', passed: '#22c55e' }[(s || '').toLowerCase()] || 'var(--text-muted)';
        return '<span style="padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600;background:' + c + '22;color:' + c + ';">' + esc(s || 'unknown') + '</span>';
    }

    function stat(label, value, color) {
        return '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:16px;text-align:center;">' +
            '<div style="font-size:28px;font-weight:700;color:' + (color || 'var(--text-primary)') + ';">' + esc(String(value)) + '</div>' +
            '<div style="font-size:12px;color:var(--text-muted);margin-top:4px;">' + esc(label) + '</div></div>';
    }

    function card(inner) { return '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:16px;">' + inner + '</div>'; }

    function btn(text, onclick, cls) { return '<button class="' + (cls || 'btn-primary btn-small') + '" onclick="' + onclick + '">' + text + '</button>'; }

    function backBtn(text, onclick) { return '<button class="btn-secondary btn-small" onclick="' + onclick + '" style="margin-bottom:12px;">&larr; ' + text + '</button>'; }

    function emptyState(icon, title, subtitle, action) {
        return '<div style="color:var(--text-muted);padding:40px;text-align:center;">' +
            '<div style="font-size:48px;margin-bottom:12px;">' + icon + '</div>' +
            '<div style="font-size:15px;font-weight:600;margin-bottom:4px;">' + title + '</div>' +
            '<div style="font-size:13px;">' + subtitle + '</div>' +
            (action || '') + '</div>';
    }

    function jsonParse(s, fallback) { try { return JSON.parse(s || JSON.stringify(fallback)); } catch (e) { return fallback; } }

    function showDetail(html) {
        var el = document.getElementById('academy-detail');
        var tabs = document.getElementById('academy-tabs');
        var stats = document.getElementById('academy-stats');
        document.querySelectorAll('.academy-tab-content').forEach(function (c) { c.style.display = 'none'; });
        if (tabs) tabs.style.display = 'none';
        if (stats) stats.style.display = 'none';
        if (el) { el.style.display = 'block'; el.innerHTML = html; }
    }

    function showTabs() {
        var el = document.getElementById('academy-detail');
        var tabs = document.getElementById('academy-tabs');
        var stats = document.getElementById('academy-stats');
        if (el) el.style.display = 'none';
        if (tabs) tabs.style.display = 'flex';
        if (stats) stats.style.display = 'grid';
        switchTab(currentTab);
    }

    // ===== Dashboard Stats =====
    function loadDashboard() {
        api('GET', '/dashboard').then(function (d) {
            var el = document.getElementById('academy-stats');
            if (!el) return;
            var s = d.stats || {};
            el.innerHTML = stat('Learning Paths', s.total_paths || 0, '#3b82f6') +
                stat('Enrolled', s.total_enrollments || (d.enrollments || []).length || 0, '#22c55e') +
                stat('Exercises Done', s.exercises_completed || 0, '#f59e0b') +
                stat('Competencies', (d.competencies || []).length || 0, '#a855f7');
        }).catch(function () {
            var el = document.getElementById('academy-stats');
            if (el) el.innerHTML = stat('Learning Paths', 0) + stat('Enrolled', 0) + stat('Exercises Done', 0) + stat('Competencies', 0);
        });
    }

    // ===== Learning Paths List =====
    function loadPaths() {
        var el = document.getElementById('academy-tab-paths');
        if (!el) return;
        el.innerHTML = '<div style="color:var(--text-muted);padding:20px;">Loading...</div>';
        api('GET', '/paths').then(function (d) {
            var paths = d.learning_paths || [];
            if (!paths.length) {
                el.innerHTML = emptyState('&#128218;', 'No learning paths yet', 'Create your first learning path to get started.',
                    '<div style="margin-top:16px;">' + btn('Create Learning Path', 'academyCreatePath()') + '</div>');
                return;
            }
            var html = '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:16px;">';
            paths.forEach(function (p) {
                var tags = jsonParse(p.tags_json, []);
                html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:10px;padding:20px;cursor:pointer;transition:border-color .15s;" onclick="academyOpenPath(\'' + p.id + '\')" onmouseenter="this.style.borderColor=\'var(--accent-color)\'" onmouseleave="this.style.borderColor=\'var(--border-color)\'">';
                html += '<div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;">';
                html += '<span style="font-size:28px;">' + esc(p.icon || '📚') + '</span>';
                html += '<div><div style="font-weight:600;font-size:15px;">' + esc(p.title) + '</div>';
                html += '<div style="font-size:12px;color:var(--text-muted);">' + esc(p.category || '') + '</div></div></div>';
                html += '<div style="font-size:13px;color:var(--text-secondary);margin-bottom:12px;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;">' + esc(p.description) + '</div>';
                html += '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">';
                html += diffBadge(p.difficulty);
                if (p.estimated_hours) html += '<span style="font-size:12px;color:var(--text-muted);">' + p.estimated_hours + 'h</span>';
                if (p.course_count) html += '<span style="font-size:12px;color:var(--text-muted);">' + p.course_count + ' courses</span>';
                if (p.enrolled_count) html += '<span style="font-size:12px;color:var(--text-muted);">' + p.enrolled_count + ' enrolled</span>';
                html += '</div>';
                if (tags.length) {
                    html += '<div style="display:flex;gap:4px;flex-wrap:wrap;margin-top:8px;">';
                    tags.slice(0, 4).forEach(function (t) { html += '<span style="font-size:11px;padding:2px 6px;border-radius:3px;background:var(--border-color);color:var(--text-secondary);">' + esc(t) + '</span>'; });
                    html += '</div>';
                }
                html += '</div>';
            });
            html += '</div>';
            html += '<div style="margin-top:16px;">' + btn('Create Learning Path', 'academyCreatePath()') + '</div>';
            el.innerHTML = html;
        }).catch(function (e) { el.innerHTML = '<div style="color:var(--danger-color);padding:20px;">Failed to load: ' + esc(e.message) + '</div>'; });
    }

    // ===== Path Detail =====
    function openPath(id) {
        navStack = [{ type: 'paths' }];
        showDetail('<div style="color:var(--text-muted);padding:20px;">Loading...</div>');
        Promise.all([api('GET', '/paths/' + id), api('GET', '/paths/' + id + '/courses')]).then(function (r) {
            var lp = r[0].learning_path || r[0];
            var courses = r[1].courses || [];
            var html = backBtn('Back to paths', 'academyShowTabs()');
            html += '<div style="display:flex;align-items:center;gap:12px;margin-bottom:8px;">';
            html += '<span style="font-size:36px;">' + esc(lp.icon || '📚') + '</span>';
            html += '<div><h3 style="margin:0;">' + esc(lp.title) + '</h3>';
            html += '<span style="font-size:13px;color:var(--text-muted);">' + esc(lp.category || '') + ' &middot; ' + (lp.estimated_hours || '?') + ' hours</span></div></div>';
            html += '<p style="font-size:14px;color:var(--text-secondary);margin:8px 0 12px;">' + esc(lp.description) + '</p>';
            html += '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:20px;">';
            html += diffBadge(lp.difficulty);
            html += btn('Enroll', "academyEnroll('" + id + "')");
            html += btn('Start Learning Chat', "academyStartChat('" + esc(lp.title).replace(/'/g, "\\'") + "')", 'btn-secondary btn-small');
            html += btn('Edit', "academyEditPath('" + id + "')", 'btn-secondary btn-small');
            html += btn('Delete', "academyDeletePath('" + id + "')", 'btn-secondary btn-small');
            html += btn('Add Course', "academyCreateCourse('" + id + "')", 'btn-secondary btn-small');
            html += '</div>';

            if (courses.length) {
                html += '<h4 style="margin-bottom:10px;">Courses (' + courses.length + ')</h4>';
                html += '<div style="display:flex;flex-direction:column;gap:10px;">';
                courses.forEach(function (c, i) {
                    html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:14px 18px;cursor:pointer;transition:border-color .15s;" onclick="academyOpenCourse(\'' + c.id + '\',\'' + id + '\')" onmouseenter="this.style.borderColor=\'var(--accent-color)\'" onmouseleave="this.style.borderColor=\'var(--border-color)\'">';
                    html += '<div style="display:flex;justify-content:space-between;align-items:center;">';
                    html += '<div><span style="color:var(--text-muted);font-size:12px;margin-right:8px;">#' + (i + 1) + '</span><strong>' + esc(c.title) + '</strong></div>';
                    html += '<div style="display:flex;gap:8px;align-items:center;">' + diffBadge(c.difficulty);
                    if (c.estimated_minutes) html += '<span style="font-size:12px;color:var(--text-muted);">' + c.estimated_minutes + ' min</span>';
                    if (c.lesson_count) html += '<span style="font-size:12px;color:var(--text-muted);">' + c.lesson_count + ' lessons</span>';
                    html += '</div></div>';
                    if (c.description) html += '<div style="font-size:13px;color:var(--text-secondary);margin-top:4px;">' + esc(c.description) + '</div>';
                    html += '</div>';
                });
                html += '</div>';
            } else {
                html += emptyState('&#128214;', 'No courses yet', 'Add a course to start building this learning path.');
            }
            showDetail(html);
        }).catch(function (e) { showDetail('<div style="color:var(--danger-color);padding:20px;">Failed: ' + esc(e.message) + '</div>' + backBtn('Back', 'academyShowTabs()')); });
    }

    // ===== Course Detail =====
    function openCourse(id, pathId) {
        showDetail('<div style="color:var(--text-muted);padding:20px;">Loading course...</div>');
        Promise.all([api('GET', '/courses/' + id), api('GET', '/courses/' + id + '/lessons')]).then(function (r) {
            var c = r[0].course || r[0];
            var lessons = r[1].lessons || [];
            var objectives = jsonParse(c.objectives_json, []);
            var pid = pathId || c.learning_path_id;

            var html = backBtn('Back to path', "academyOpenPath('" + pid + "')");
            html += '<h3 style="margin:0 0 4px;">' + esc(c.title) + '</h3>';
            html += '<p style="font-size:14px;color:var(--text-secondary);margin:4px 0 12px;">' + esc(c.description) + '</p>';
            html += '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:16px;">';
            html += diffBadge(c.difficulty);
            if (c.estimated_minutes) html += '<span style="font-size:12px;color:var(--text-muted);">' + c.estimated_minutes + ' min</span>';
            html += btn('Start Learning Chat', "academyStartChat('" + esc(c.title).replace(/'/g, "\\'") + "')", 'btn-primary btn-small');
            html += btn('Edit', "academyEditCourse('" + id + "','" + pid + "')", 'btn-secondary btn-small');
            html += btn('Delete', "academyDeleteCourse('" + id + "','" + pid + "')", 'btn-secondary btn-small');
            html += btn('Add Lesson', "academyCreateLesson('" + id + "','" + pid + "')", 'btn-secondary btn-small');
            html += '</div>';

            if (objectives.length) {
                html += '<div style="margin-bottom:16px;"><strong style="font-size:13px;">Objectives:</strong><ul style="margin:4px 0 0;padding-left:20px;">';
                objectives.forEach(function (o) { html += '<li style="font-size:13px;color:var(--text-secondary);">' + esc(o) + '</li>'; });
                html += '</ul></div>';
            }

            if (lessons.length) {
                html += '<h4 style="margin-bottom:10px;">Lessons (' + lessons.length + ')</h4>';
                html += '<div style="display:flex;flex-direction:column;gap:8px;">';
                lessons.forEach(function (l, i) {
                    html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:12px 16px;cursor:pointer;transition:border-color .15s;" onclick="academyOpenLesson(\'' + l.id + '\',\'' + id + '\',\'' + pid + '\')" onmouseenter="this.style.borderColor=\'var(--accent-color)\'" onmouseleave="this.style.borderColor=\'var(--border-color)\'">';
                    html += '<div style="display:flex;justify-content:space-between;align-items:center;">';
                    html += '<div><span style="color:var(--text-muted);font-size:12px;margin-right:8px;">' + (i + 1) + '.</span><strong style="font-size:14px;">' + esc(l.title) + '</strong>';
                    if (l.lesson_type && l.lesson_type !== 'guided') html += ' <span style="font-size:11px;color:var(--text-muted);">(' + esc(l.lesson_type) + ')</span>';
                    html += '</div>';
                    html += '<div style="display:flex;gap:8px;align-items:center;">';
                    if (l.exercise_count) html += '<span style="font-size:12px;color:var(--accent-color);">' + l.exercise_count + ' exercises</span>';
                    if (l.estimated_minutes) html += '<span style="font-size:12px;color:var(--text-muted);">' + l.estimated_minutes + ' min</span>';
                    html += '</div></div>';
                    if (l.description) html += '<div style="font-size:13px;color:var(--text-secondary);margin-top:4px;">' + esc(l.description) + '</div>';
                    html += '</div>';
                });
                html += '</div>';
            } else {
                html += emptyState('&#128221;', 'No lessons yet', 'Add lessons to build this course.');
            }
            showDetail(html);
        }).catch(function (e) { showDetail('<div style="color:var(--danger-color);padding:20px;">Failed: ' + esc(e.message) + '</div>'); });
    }

    // ===== Lesson Detail =====
    function openLesson(id, courseId, pathId) {
        showDetail('<div style="color:var(--text-muted);padding:20px;">Loading lesson...</div>');
        currentLesson = { id: id, courseId: courseId, pathId: pathId };
        Promise.all([api('GET', '/lessons/' + id), api('GET', '/lessons/' + id + '/exercises'), api('GET', '/progress')]).then(function (r) {
            var l = r[0].lesson || r[0];
            var exercises = r[1].exercises || [];
            var allProgress = r[2].progress || [];
            // Build a map of exercise_id -> progress record for quick lookup
            var progressMap = {};
            allProgress.forEach(function (p) { progressMap[p.exercise_id] = p; });
            var content = jsonParse(l.content_json, {});

            var html = backBtn('Back to course', "academyOpenCourse('" + courseId + "','" + pathId + "')");
            html += '<h3 style="margin:0 0 4px;">' + esc(l.title) + '</h3>';
            if (l.description) html += '<p style="font-size:14px;color:var(--text-secondary);margin:4px 0 8px;">' + esc(l.description) + '</p>';
            html += '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:16px;">';
            if (l.lesson_type) html += '<span style="font-size:12px;padding:2px 8px;border-radius:4px;background:var(--border-color);color:var(--text-secondary);">' + esc(l.lesson_type) + '</span>';
            if (l.estimated_minutes) html += '<span style="font-size:12px;color:var(--text-muted);">' + l.estimated_minutes + ' min</span>';
            html += btn('Start Learning Chat', "academyStartChat('" + esc(l.title).replace(/'/g, "\\'") + "')", 'btn-primary btn-small');
            html += btn('Edit', "academyEditLesson('" + id + "','" + courseId + "','" + pathId + "')", 'btn-secondary btn-small');
            html += btn('Delete', "academyDeleteLesson('" + id + "','" + courseId + "','" + pathId + "')", 'btn-secondary btn-small');
            html += btn('Add Exercise', "academyCreateExercise('" + id + "','" + courseId + "','" + pathId + "')", 'btn-secondary btn-small');
            html += '</div>';

            // Lesson content
            if (content.markdown || content.text || content.html) {
                html += '<div style="background:var(--bg-secondary);border-radius:8px;padding:16px;margin-bottom:20px;font-size:14px;line-height:1.6;">';
                html += esc(content.markdown || content.text || content.html || '');
                html += '</div>';
            }

            // Exercises
            if (exercises.length) {
                html += '<h4 style="margin-bottom:10px;">Exercises (' + exercises.length + ')</h4>';
                html += '<div style="display:flex;flex-direction:column;gap:10px;">';
                exercises.forEach(function (ex, i) {
                    var hints = jsonParse(ex.hints_json, []);
                    var tools = jsonParse(ex.expected_tools_json, []);
                    html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:16px;">';
                    html += '<div style="display:flex;justify-content:space-between;align-items:start;">';
                    html += '<div><strong>' + (i + 1) + '. ' + esc(ex.title) + '</strong>';
                    if (ex.exercise_type && ex.exercise_type !== 'guided') html += ' <span style="font-size:11px;color:var(--text-muted);">(' + esc(ex.exercise_type) + ')</span>';
                    html += '</div>';
                    html += '<div style="display:flex;gap:6px;">';
                    if (ex.points) html += '<span style="font-size:12px;font-weight:600;color:var(--accent-color);">' + ex.points + ' pts</span>';
                    if (ex.max_attempts) html += '<span style="font-size:12px;color:var(--text-muted);">' + ex.max_attempts + ' attempts</span>';
                    html += '</div></div>';
                    if (ex.description) html += '<div style="font-size:13px;color:var(--text-secondary);margin-top:4px;">' + esc(ex.description) + '</div>';
                    if (ex.objective) html += '<div style="font-size:13px;color:var(--text-primary);margin-top:6px;"><strong>Objective:</strong> ' + esc(ex.objective) + '</div>';

                    // Instructions
                    var instructions = jsonParse(ex.instructions_json, []);
                    if (instructions.length) {
                        html += '<div style="margin-top:8px;"><strong style="font-size:12px;">Instructions:</strong><ol style="margin:4px 0 0;padding-left:20px;font-size:13px;">';
                        instructions.forEach(function (inst) { html += '<li style="margin-bottom:2px;">' + esc(typeof inst === 'string' ? inst : inst.text || JSON.stringify(inst)) + '</li>'; });
                        html += '</ol></div>';
                    }

                    // Tools
                    if (tools.length) {
                        html += '<div style="margin-top:6px;display:flex;gap:4px;flex-wrap:wrap;">';
                        tools.forEach(function (t) { html += '<span style="font-size:11px;padding:2px 6px;border-radius:3px;background:var(--accent-color)22;color:var(--accent-color);">' + esc(typeof t === 'string' ? t : t.name || JSON.stringify(t)) + '</span>'; });
                        html += '</div>';
                    }

                    // Hints (collapsible)
                    if (hints.length) {
                        html += '<details style="margin-top:8px;"><summary style="font-size:12px;color:var(--text-muted);cursor:pointer;">Show hints (' + hints.length + ')</summary>';
                        html += '<ul style="margin:4px 0 0;padding-left:20px;font-size:13px;color:var(--text-secondary);">';
                        hints.forEach(function (h) { html += '<li>' + esc(typeof h === 'string' ? h : h.text || JSON.stringify(h)) + '</li>'; });
                        html += '</ul></details>';
                    }

                    // Action buttons
                    html += '<div style="display:flex;gap:6px;margin-top:10px;">';
                    var prog = progressMap[ex.id];
                    var progStatus = prog ? prog.status : 'not_started';
                    if (progStatus === 'completed' || progStatus === 'passed') {
                        html += '<span style="font-size:12px;padding:4px 10px;border-radius:4px;background:#22c55e22;color:#22c55e;font-weight:600;">&#10003; Completed</span>';
                        html += btn('Review', "academyOpenExercise('" + ex.id + "','" + id + "','" + courseId + "','" + pathId + "')", 'btn-secondary btn-small');
                    } else if (progStatus === 'in_progress') {
                        html += btn('&#9654; Continue Exercise', "academyOpenExercise('" + ex.id + "','" + id + "','" + courseId + "','" + pathId + "')", 'btn-primary btn-small');
                    } else {
                        html += btn('Start Exercise', "academyStartExercise('" + ex.id + "','" + id + "','" + courseId + "','" + pathId + "')", 'btn-primary btn-small');
                    }
                    html += btn('Practice in Chat', "academyStartChat('" + esc(ex.title).replace(/'/g, "\\'") + "')", 'btn-secondary btn-small');
                    html += '</div>';
                    html += '</div>';
                });
                html += '</div>';
            } else {
                html += emptyState('&#9999;&#65039;', 'No exercises yet', 'Add exercises for hands-on practice.');
            }
            showDetail(html);
        }).catch(function (e) { showDetail('<div style="color:var(--danger-color);padding:20px;">Failed: ' + esc(e.message) + '</div>'); });
    }

    // ===== Enrollments =====
    function loadEnrollments() {
        var el = document.getElementById('academy-tab-enrollments');
        if (!el) return;
        el.innerHTML = '<div style="color:var(--text-muted);padding:20px;">Loading...</div>';
        api('GET', '/enrollments').then(function (d) {
            var items = d.enrollments || [];
            if (!items.length) { el.innerHTML = emptyState('&#127891;', 'No enrollments yet', 'Enroll in a learning path to start tracking progress.'); return; }
            var html = '<div style="display:flex;flex-direction:column;gap:10px;">';
            items.forEach(function (e) {
                html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:14px 18px;display:flex;justify-content:space-between;align-items:center;cursor:pointer;" onclick="academyOpenPath(\'' + esc(e.learning_path_id) + '\')">';
                html += '<div><div style="font-weight:600;">' + esc(e.learning_path_title || e.learning_path_id) + '</div>';
                html += '<div style="font-size:12px;color:var(--text-muted);">Enrolled: ' + esc((e.created_at || '').substring(0, 10)) + '</div></div>';
                html += '<div style="display:flex;gap:8px;align-items:center;">' + statusBadge(e.status);
                html += btn('Resume', "academyOpenPath('" + esc(e.learning_path_id) + "')", 'btn-secondary btn-small');
                html += '</div></div>';
            });
            html += '</div>';
            el.innerHTML = html;
        }).catch(function (e) { el.innerHTML = '<div style="color:var(--danger-color);padding:20px;">' + esc(e.message) + '</div>'; });
    }

    // ===== Progress =====
    function loadProgress() {
        var el = document.getElementById('academy-tab-progress');
        if (!el) return;
        el.innerHTML = '<div style="color:var(--text-muted);padding:20px;">Loading...</div>';
        api('GET', '/progress').then(function (d) {
            var items = d.progress || [];
            if (!items.length) { el.innerHTML = emptyState('&#128200;', 'No progress recorded', 'Complete exercises to track your learning.'); return; }
            var html = '<table style="width:100%;border-collapse:collapse;font-size:13px;">';
            html += '<thead><tr style="border-bottom:2px solid var(--border-color);text-align:left;"><th style="padding:8px;">Exercise</th><th style="padding:8px;">Status</th><th style="padding:8px;">Best Score</th><th style="padding:8px;">Attempts</th><th style="padding:8px;">Updated</th></tr></thead><tbody>';
            items.forEach(function (p) {
                html += '<tr style="border-bottom:1px solid var(--border-color);">';
                html += '<td style="padding:8px;">' + esc(p.exercise_title || p.exercise_id) + '</td>';
                html += '<td style="padding:8px;">' + statusBadge(p.status) + '</td>';
                html += '<td style="padding:8px;">' + (p.best_score != null && p.best_score > 0 ? p.best_score + '%' : (p.score != null ? p.score + '%' : '-')) + '</td>';
                html += '<td style="padding:8px;">' + (p.total_attempts || p.attempts || 0) + '</td>';
                html += '<td style="padding:8px;color:var(--text-muted);">' + esc((p.updated_at || '').substring(0, 10)) + '</td></tr>';
            });
            html += '</tbody></table>';
            el.innerHTML = html;
        }).catch(function (e) { el.innerHTML = '<div style="color:var(--danger-color);padding:20px;">' + esc(e.message) + '</div>'; });
    }

    // ===== Labs =====
    function loadLabs() {
        var el = document.getElementById('academy-tab-labs');
        if (!el) return;
        el.innerHTML = '<div style="color:var(--text-muted);padding:20px;">Loading...</div>';
        Promise.all([api('GET', '/labs'), api('GET', '/lab-instances').catch(function () { return { instances: [] }; })]).then(function (r) {
            var labs = r[0].labs || [];
            var instances = r[1].instances || [];
            if (!labs.length && !instances.length) {
                el.innerHTML = emptyState('&#129514;', 'No labs configured', 'Labs provide sandboxed environments for hands-on practice.',
                    '<div style="margin-top:16px;">' + btn('Create Lab', 'academyCreateLab()') + '</div>');
                return;
            }

            var html = '';
            // Active instances
            if (instances.length) {
                html += '<h4 style="margin-bottom:10px;">Active Lab Instances</h4>';
                html += '<div style="display:flex;flex-direction:column;gap:8px;margin-bottom:20px;">';
                instances.forEach(function (inst) {
                    html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:12px 16px;display:flex;justify-content:space-between;align-items:center;">';
                    html += '<div><strong>' + esc(inst.lab_title || inst.lab_id) + '</strong>';
                    html += '<div style="font-size:12px;color:var(--text-muted);">Started: ' + esc((inst.started_at || inst.created_at || '').substring(0, 19).replace('T', ' ')) + '</div></div>';
                    html += '<div style="display:flex;gap:6px;align-items:center;">' + statusBadge(inst.status || 'running');
                    html += btn('Stop', "academyStopLabInstance('" + inst.id + "')", 'btn-secondary btn-small');
                    html += '</div></div>';
                });
                html += '</div>';
            }

            // Available labs
            if (labs.length) {
                html += '<h4 style="margin-bottom:10px;">Available Labs</h4>';
                html += '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px;">';
                labs.forEach(function (l) {
                    html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:16px;">';
                    html += '<div style="font-weight:600;margin-bottom:4px;">' + esc(l.title) + '</div>';
                    if (l.description) html += '<div style="font-size:12px;color:var(--text-muted);margin-bottom:8px;">' + esc(l.description) + '</div>';
                    html += '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px;">';
                    if (l.image) html += '<span style="font-size:11px;padding:2px 6px;border-radius:3px;background:var(--border-color);">' + esc(l.image) + '</span>';
                    if (l.lab_type) html += '<span style="font-size:11px;color:var(--text-muted);">' + esc(l.lab_type) + '</span>';
                    if (l.duration_minutes) html += '<span style="font-size:11px;color:var(--text-muted);">' + l.duration_minutes + ' min</span>';
                    html += '</div>';
                    html += '<div style="display:flex;gap:6px;">';
                    html += btn('Launch', "academyLaunchLab('" + l.id + "')", 'btn-primary btn-small');
                    html += btn('Edit', "academyEditLab('" + l.id + "')", 'btn-secondary btn-small');
                    html += btn('Delete', "academyDeleteLab('" + l.id + "')", 'btn-secondary btn-small');
                    html += '</div></div>';
                });
                html += '</div>';
            }
            html += '<div style="margin-top:16px;">' + btn('Create Lab', 'academyCreateLab()', 'btn-secondary btn-small') + '</div>';
            el.innerHTML = html;
        }).catch(function (e) { el.innerHTML = '<div style="color:var(--danger-color);padding:20px;">' + esc(e.message) + '</div>'; });
    }

    // ===== CRUD Operations =====
    function formModal(title, fields, onSave) {
        var overlay = document.createElement('div');
        overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,.5);z-index:9999;display:flex;align-items:center;justify-content:center;';
        var modal = document.createElement('div');
        modal.style.cssText = 'background:var(--card-bg);border-radius:12px;padding:24px;max-width:520px;width:90%;max-height:80vh;overflow-y:auto;';
        modal.innerHTML = '<h3 style="margin:0 0 16px;">' + title + '</h3>';
        var form = document.createElement('form');
        fields.forEach(function (f) {
            var group = document.createElement('div');
            group.style.cssText = 'margin-bottom:12px;';
            group.innerHTML = '<label style="font-size:13px;font-weight:600;display:block;margin-bottom:4px;">' + esc(f.label) + '</label>';
            var input;
            if (f.type === 'textarea') {
                input = document.createElement('textarea');
                input.rows = 3;
            } else if (f.type === 'select') {
                input = document.createElement('select');
                (f.options || []).forEach(function (o) { var opt = document.createElement('option'); opt.value = o; opt.textContent = o; input.appendChild(opt); });
            } else if (f.type === 'checkbox') {
                input = document.createElement('input');
                input.type = 'checkbox';
                input.checked = !!f.value;
            } else {
                input = document.createElement('input');
                input.type = f.type || 'text';
            }
            input.name = f.name;
            if (f.type !== 'checkbox') input.value = f.value || '';
            input.className = 'form-input';
            input.style.cssText = 'width:100%;padding:8px 10px;';
            if (f.placeholder) input.placeholder = f.placeholder;
            group.appendChild(input);
            form.appendChild(group);
        });
        var btns = document.createElement('div');
        btns.style.cssText = 'display:flex;gap:8px;justify-content:flex-end;margin-top:16px;';
        btns.innerHTML = '<button type="button" class="btn-secondary btn-small" id="academy-modal-cancel">Cancel</button><button type="submit" class="btn-primary btn-small">Save</button>';
        form.appendChild(btns);
        modal.appendChild(form);
        overlay.appendChild(modal);
        document.body.appendChild(overlay);
        overlay.querySelector('#academy-modal-cancel').onclick = function () { document.body.removeChild(overlay); };
        overlay.onclick = function (ev) { if (ev.target === overlay) document.body.removeChild(overlay); };
        form.onsubmit = function (ev) {
            ev.preventDefault();
            var data = {};
            fields.forEach(function (f) {
                var el = form.querySelector('[name="' + f.name + '"]');
                if (f.type === 'checkbox') data[f.name] = el.checked;
                else if (f.type === 'number') data[f.name] = Number(el.value) || 0;
                else data[f.name] = el.value;
            });
            document.body.removeChild(overlay);
            onSave(data);
        };
    }

    // Path CRUD
    function createPath() {
        formModal('Create Learning Path', [
            { name: 'title', label: 'Title', placeholder: 'e.g. Web Application Security' },
            { name: 'description', label: 'Description', type: 'textarea' },
            { name: 'category', label: 'Category', placeholder: 'e.g. Offensive Security' },
            { name: 'difficulty', label: 'Difficulty', type: 'select', options: ['beginner', 'intermediate', 'advanced', 'expert'] },
            { name: 'icon', label: 'Icon', value: '📚', placeholder: 'emoji' },
            { name: 'estimated_hours', label: 'Estimated Hours', type: 'number' },
            { name: 'published', label: 'Published', type: 'checkbox', value: true }
        ], function (d) {
            d.slug = d.title.toLowerCase().replace(/[^a-z0-9]+/g, '-');
            d.estimated_hours = Number(d.estimated_hours) || 0;
            api('POST', '/paths', d).then(function () { loadPaths(); loadDashboard(); notify('Learning path created', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
        });
    }

    function editPath(id) {
        api('GET', '/paths/' + id).then(function (r) {
            var p = r.learning_path || r;
            formModal('Edit Learning Path', [
                { name: 'title', label: 'Title', value: p.title },
                { name: 'description', label: 'Description', type: 'textarea', value: p.description },
                { name: 'category', label: 'Category', value: p.category },
                { name: 'difficulty', label: 'Difficulty', type: 'select', options: ['beginner', 'intermediate', 'advanced', 'expert'], value: p.difficulty },
                { name: 'icon', label: 'Icon', value: p.icon },
                { name: 'estimated_hours', label: 'Estimated Hours', type: 'number', value: p.estimated_hours },
                { name: 'published', label: 'Published', type: 'checkbox', value: p.published }
            ], function (d) {
                d.slug = d.title.toLowerCase().replace(/[^a-z0-9]+/g, '-');
                d.estimated_hours = Number(d.estimated_hours) || 0;
                api('PUT', '/paths/' + id, d).then(function () { openPath(id); notify('Updated', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
            });
        });
    }

    function deletePath(id) {
        if (!confirm('Delete this learning path and all its courses?')) return;
        api('DELETE', '/paths/' + id).then(function () { showTabs(); loadPaths(); loadDashboard(); notify('Deleted', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
    }

    // Course CRUD
    function createCourse(pathId) {
        formModal('Add Course', [
            { name: 'title', label: 'Title', placeholder: 'e.g. SQL Injection Fundamentals' },
            { name: 'description', label: 'Description', type: 'textarea' },
            { name: 'difficulty', label: 'Difficulty', type: 'select', options: ['beginner', 'intermediate', 'advanced', 'expert'] },
            { name: 'estimated_minutes', label: 'Estimated Minutes', type: 'number' },
            { name: 'published', label: 'Published', type: 'checkbox', value: true }
        ], function (d) {
            d.slug = d.title.toLowerCase().replace(/[^a-z0-9]+/g, '-');
            d.learning_path_id = pathId;
            api('POST', '/paths/' + pathId + '/courses', d).then(function () { openPath(pathId); notify('Course added', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
        });
    }

    function editCourse(id, pathId) {
        api('GET', '/courses/' + id).then(function (r) {
            var c = r.course || r;
            formModal('Edit Course', [
                { name: 'title', label: 'Title', value: c.title },
                { name: 'description', label: 'Description', type: 'textarea', value: c.description },
                { name: 'difficulty', label: 'Difficulty', type: 'select', options: ['beginner', 'intermediate', 'advanced', 'expert'], value: c.difficulty },
                { name: 'estimated_minutes', label: 'Estimated Minutes', type: 'number', value: c.estimated_minutes },
                { name: 'published', label: 'Published', type: 'checkbox', value: c.published }
            ], function (d) {
                d.slug = d.title.toLowerCase().replace(/[^a-z0-9]+/g, '-');
                api('PUT', '/courses/' + id, d).then(function () { openCourse(id, pathId); notify('Updated', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
            });
        });
    }

    function deleteCourse(id, pathId) {
        if (!confirm('Delete this course and all its lessons?')) return;
        api('DELETE', '/courses/' + id).then(function () { openPath(pathId); notify('Deleted', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
    }

    // Lesson CRUD
    function createLesson(courseId, pathId) {
        formModal('Add Lesson', [
            { name: 'title', label: 'Title', placeholder: 'e.g. Understanding UNION-based injection' },
            { name: 'description', label: 'Description', type: 'textarea' },
            { name: 'lesson_type', label: 'Type', type: 'select', options: ['guided', 'tutorial', 'challenge', 'lab', 'quiz'] },
            { name: 'estimated_minutes', label: 'Estimated Minutes', type: 'number' },
            { name: 'published', label: 'Published', type: 'checkbox', value: true }
        ], function (d) {
            d.slug = d.title.toLowerCase().replace(/[^a-z0-9]+/g, '-');
            d.course_id = courseId;
            api('POST', '/courses/' + courseId + '/lessons', d).then(function () { openCourse(courseId, pathId); notify('Lesson added', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
        });
    }

    function editLesson(id, courseId, pathId) {
        api('GET', '/lessons/' + id).then(function (r) {
            var l = r.lesson || r;
            formModal('Edit Lesson', [
                { name: 'title', label: 'Title', value: l.title },
                { name: 'description', label: 'Description', type: 'textarea', value: l.description },
                { name: 'lesson_type', label: 'Type', type: 'select', options: ['guided', 'tutorial', 'challenge', 'lab', 'quiz'], value: l.lesson_type },
                { name: 'estimated_minutes', label: 'Estimated Minutes', type: 'number', value: l.estimated_minutes },
                { name: 'published', label: 'Published', type: 'checkbox', value: l.published }
            ], function (d) {
                d.slug = d.title.toLowerCase().replace(/[^a-z0-9]+/g, '-');
                api('PUT', '/lessons/' + id, d).then(function () { openLesson(id, courseId, pathId); notify('Updated', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
            });
        });
    }

    function deleteLesson(id, courseId, pathId) {
        if (!confirm('Delete this lesson and all its exercises?')) return;
        api('DELETE', '/lessons/' + id).then(function () { openCourse(courseId, pathId); notify('Deleted', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
    }

    // Exercise CRUD
    function createExercise(lessonId, courseId, pathId) {
        formModal('Add Exercise', [
            { name: 'title', label: 'Title', placeholder: 'e.g. Extract database version via UNION' },
            { name: 'description', label: 'Description', type: 'textarea' },
            { name: 'objective', label: 'Objective', type: 'textarea', placeholder: 'What should the student achieve?' },
            { name: 'exercise_type', label: 'Type', type: 'select', options: ['guided', 'challenge', 'ctf', 'lab', 'quiz'] },
            { name: 'points', label: 'Points', type: 'number', value: '10' },
            { name: 'max_attempts', label: 'Max Attempts (0=unlimited)', type: 'number', value: '0' }
        ], function (d) {
            d.lesson_id = lessonId;
            api('POST', '/lessons/' + lessonId + '/exercises', d).then(function () { openLesson(lessonId, courseId, pathId); notify('Exercise added', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
        });
    }

    // Lab CRUD
    function createLab() {
        formModal('Create Lab', [
            { name: 'title', label: 'Title', placeholder: 'e.g. SQL Injection Practice Lab' },
            { name: 'description', label: 'Description', type: 'textarea' },
            { name: 'lab_type', label: 'Type', type: 'select', options: ['docker', 'compose', 'vm', 'cloud'] },
            { name: 'image', label: 'Docker Image', value: 'veritysec-tools:latest' },
            { name: 'duration_minutes', label: 'Duration (minutes)', type: 'number', value: '60' },
            { name: 'published', label: 'Published', type: 'checkbox', value: true }
        ], function (d) {
            api('POST', '/labs', d).then(function () { loadLabs(); notify('Lab created', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
        });
    }

    function editLab(id) {
        api('GET', '/labs/' + id).then(function (r) {
            var l = r.lab || r;
            formModal('Edit Lab', [
                { name: 'title', label: 'Title', value: l.title },
                { name: 'description', label: 'Description', type: 'textarea', value: l.description },
                { name: 'lab_type', label: 'Type', type: 'select', options: ['docker', 'compose', 'vm', 'cloud'], value: l.lab_type },
                { name: 'image', label: 'Docker Image', value: l.image },
                { name: 'duration_minutes', label: 'Duration (minutes)', type: 'number', value: l.duration_minutes },
                { name: 'published', label: 'Published', type: 'checkbox', value: l.published }
            ], function (d) {
                api('PUT', '/labs/' + id, d).then(function () { loadLabs(); notify('Updated', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
            });
        });
    }

    function deleteLab(id) {
        if (!confirm('Delete this lab?')) return;
        api('DELETE', '/labs/' + id).then(function () { loadLabs(); notify('Deleted', 'success'); }).catch(function (e) { notify('Failed: ' + e.message, 'error'); });
    }

    // Exercise actions
    function startExercise(id, lessonId, courseId, pathId) {
        api('POST', '/exercises/' + id + '/start', {}).then(function () {
            var lid = lessonId || (currentLesson && currentLesson.id);
            var cid = courseId || (currentLesson && currentLesson.courseId);
            var pid = pathId || (currentLesson && currentLesson.pathId);
            openExercise(id, lid, cid, pid);
        }).catch(function (e) { notify(e.message, 'error'); });
    }

    var currentAttempt = null;

    function openExercise(id, lessonId, courseId, pathId) {
        showDetail('<div style="color:var(--text-muted);padding:20px;">Loading exercise...</div>');
        Promise.all([api('GET', '/exercises/' + id), api('GET', '/exercises/' + id + '/progress')]).then(function (r) {
            var ex = r[0].exercise || r[0];
            var prog = r[1].progress || r[1] || {};
            var hints = jsonParse(ex.hints_json, []);
            var tools = jsonParse(ex.expected_tools_json, []);
            var instructions = jsonParse(ex.instructions_json, []);
            var status = prog.status || 'not_started';
            var statusColor = { completed: '#22c55e', passed: '#22c55e', in_progress: '#f59e0b', failed: '#ef4444' }[status] || '#94a3b8';

            var html = backBtn('Back to lesson', "academyOpenLesson('" + lessonId + "','" + courseId + "','" + pathId + "')");

            // Header
            html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:12px;padding:24px;margin-bottom:16px;">';
            html += '<div style="display:flex;justify-content:space-between;align-items:start;gap:12px;flex-wrap:wrap;">';
            html += '<div style="flex:1;min-width:0;">';
            html += '<div style="font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--text-muted);margin-bottom:6px;">Exercise</div>';
            html += '<h2 style="margin:0 0 6px;font-size:20px;">' + esc(ex.title) + '</h2>';
            if (ex.description) html += '<p style="font-size:14px;color:var(--text-secondary);margin:0 0 10px;">' + esc(ex.description) + '</p>';
            html += '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">';
            if (ex.exercise_type) html += '<span style="font-size:12px;padding:2px 8px;border-radius:4px;background:var(--border-color);color:var(--text-secondary);">' + esc(ex.exercise_type) + '</span>';
            if (ex.points) html += '<span style="font-size:13px;font-weight:600;color:var(--accent-color);">&#9733; ' + ex.points + ' pts</span>';
            if (ex.max_attempts) html += '<span style="font-size:12px;color:var(--text-muted);">max ' + ex.max_attempts + ' attempts</span>';
            if (prog.total_attempts) html += '<span style="font-size:12px;color:var(--text-muted);">attempts: ' + prog.total_attempts + '</span>';
            if (prog.best_score) html += '<span style="font-size:12px;color:var(--text-muted);">best: ' + prog.best_score + '%</span>';
            html += '</div></div>';
            // Status badge
            html += '<div style="text-align:center;min-width:80px;">';
            html += '<div style="font-size:28px;margin-bottom:4px;">' + ({ completed: '&#10004;', passed: '&#10004;', in_progress: '&#9889;', failed: '&#10060;' }[status] || '&#9889;') + '</div>';
            html += '<div style="font-size:11px;font-weight:600;color:' + statusColor + ';text-transform:uppercase;">' + status.replace('_', ' ') + '</div>';
            html += '</div></div></div>';

            // Objective
            if (ex.objective) {
                html += '<div style="background:var(--accent-color)11;border-left:3px solid var(--accent-color);border-radius:0 8px 8px 0;padding:12px 16px;margin-bottom:16px;">';
                html += '<div style="font-size:11px;font-weight:600;color:var(--accent-color);text-transform:uppercase;margin-bottom:4px;">Objective</div>';
                html += '<div style="font-size:14px;">' + esc(ex.objective) + '</div></div>';
            }

            // Instructions
            if (instructions.length) {
                html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:16px;margin-bottom:16px;">';
                html += '<div style="font-size:13px;font-weight:600;margin-bottom:10px;">Instructions</div>';
                html += '<ol style="margin:0;padding-left:20px;display:flex;flex-direction:column;gap:8px;">';
                instructions.forEach(function (inst) {
                    html += '<li style="font-size:14px;color:var(--text-secondary);">' + esc(typeof inst === 'string' ? inst : inst.text || JSON.stringify(inst)) + '</li>';
                });
                html += '</ol></div>';
            }

            // Tools
            if (tools.length) {
                html += '<div style="margin-bottom:16px;">';
                html += '<div style="font-size:12px;font-weight:600;color:var(--text-muted);margin-bottom:6px;">SUGGESTED TOOLS</div>';
                html += '<div style="display:flex;gap:6px;flex-wrap:wrap;">';
                tools.forEach(function (t) {
                    html += '<span style="font-size:12px;padding:4px 10px;border-radius:4px;background:var(--accent-color)22;color:var(--accent-color);font-weight:500;">' + esc(typeof t === 'string' ? t : t.name || JSON.stringify(t)) + '</span>';
                });
                html += '</div></div>';
            }

            // Hints
            if (hints.length) {
                html += '<details style="margin-bottom:16px;background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:12px 16px;">';
                html += '<summary style="font-size:13px;font-weight:600;cursor:pointer;list-style:none;display:flex;align-items:center;gap:6px;">&#128161; Show hints (' + hints.length + ')</summary>';
                html += '<ul style="margin:10px 0 0;padding-left:20px;display:flex;flex-direction:column;gap:6px;">';
                hints.forEach(function (h) {
                    html += '<li style="font-size:13px;color:var(--text-secondary);">' + esc(typeof h === 'string' ? h : h.text || JSON.stringify(h)) + '</li>';
                });
                html += '</ul></details>';
            }

            // Action buttons
            html += '<div style="display:flex;gap:10px;flex-wrap:wrap;">';
            if (status !== 'completed' && status !== 'passed') {
                html += btn('&#9889; Start Attempt', "academyStartAttempt('" + id + "','" + lessonId + "','" + courseId + "','" + pathId + "')", 'btn-primary');
                html += btn('&#128221; Submit Answer', "academySubmitExercise('" + id + "')", 'btn-secondary');
            } else {
                html += '<div style="padding:8px 16px;border-radius:6px;background:#22c55e22;color:#22c55e;font-weight:600;font-size:14px;">&#10003; Exercise Complete</div>';
            }
            html += btn('&#128172; Practice in Chat', "academyStartChat('" + esc(ex.title).replace(/'/g, "\\'") + "')", 'btn-secondary');
            html += '</div>';

            showDetail(html);
        }).catch(function (e) { showDetail('<div style="color:var(--danger-color);padding:20px;">Failed: ' + esc(e.message) + '</div>'); });
    }

    function startAttempt(exerciseId, lessonId, courseId, pathId) {
        api('POST', '/exercises/' + exerciseId + '/attempts', {}).then(function (r) {
            currentAttempt = r.attempt;
            notify('Attempt #' + currentAttempt.attempt_number + ' started', 'success');
            openExercise(exerciseId, lessonId, courseId, pathId);
        }).catch(function (e) { notify('Start attempt failed: ' + e.message, 'error'); });
    }

    function submitExercise(id) {
        formModal('Submit Exercise', [
            { name: 'answer', label: 'Your Answer / Flag', type: 'textarea', placeholder: 'Paste your answer, flag, or evidence here...' },
            { name: 'notes', label: 'Notes (optional)', type: 'textarea', placeholder: 'What approach did you use?' }
        ], function (d) {
            var submitFn;
            if (currentAttempt && currentAttempt.id) {
                submitFn = api('POST', '/attempts/' + currentAttempt.id + '/submit', d);
            } else {
                // Create attempt then submit
                submitFn = api('POST', '/exercises/' + id + '/attempts', {}).then(function (r) {
                    currentAttempt = r.attempt;
                    return api('POST', '/attempts/' + currentAttempt.id + '/submit', d);
                });
            }
            submitFn.then(function (r) {
                var attempt = r.attempt || {};
                var evaluation = {};
                try { evaluation = JSON.parse(attempt.evaluation_json || '{}'); } catch (e) { evaluation = {}; }
                currentAttempt = null;
                if (attempt.status === 'passed') {
                    var msg = 'Exercise passed! Score: ' + attempt.score + '%';
                    if (r.level_up) msg += ' — Level up: ' + r.level_up.new_level + '!';
                    notify(msg, 'success');
                } else {
                    notify('Not quite — ' + (attempt.feedback || evaluation.feedback || 'try again.'), 'error');
                }
            }).catch(function (e) { notify('Submit failed: ' + e.message, 'error'); });
        });
    }

    function launchLab(labId) {
        api('POST', '/lab-instances', { lab_id: labId }).then(function () { loadLabs(); notify('Lab launched', 'success'); }).catch(function (e) { notify('Launch failed: ' + e.message, 'error'); });
    }

    function stopLabInstance(id) {
        api('POST', '/lab-instances/' + id + '/stop', {}).then(function () { loadLabs(); notify('Lab stopped', 'success'); }).catch(function (e) { notify('Stop failed: ' + e.message, 'error'); });
    }

    function enroll(pathId) {
        api('POST', '/paths/' + pathId + '/enroll', {}).then(function () { notify('Enrolled!', 'success'); openPath(pathId); }).catch(function (e) { notify(e.message, 'error'); });
    }

    // Chat integration
    function startLearningChat(title, promptText) {
        var _stored = localStorage.getItem('veritysec-auth');
        var token = _stored ? (JSON.parse(_stored).token || null) : null;
        var headers = { 'Content-Type': 'application/json' };
        if (token) headers['Authorization'] = 'Bearer ' + token;
        fetch('/api/conversations', { method: 'POST', headers: headers, body: JSON.stringify({ title: 'Learn: ' + title }) })
            .then(function (r) { return r.json(); })
            .then(function (conv) {
                function enterChat() {
                    if (typeof window.switchPage === 'function') window.switchPage('chat');
                    if (typeof window.loadConversation === 'function') window.loadConversation(conv.id);
                    setTimeout(function () {
                        var input = document.getElementById('chat-input');
                        if (input) { input.value = promptText; if (typeof adjustTextareaHeight === 'function') adjustTextareaHeight(input); }
                    }, 300);
                }
                if (currentAttempt && currentAttempt.id && conv.id) {
                    api('POST', '/attempts/' + currentAttempt.id + '/conversation', { conversation_id: conv.id })
                        .then(enterChat)
                        .catch(function (e) {
                            notify('Failed to link learning session: ' + e.message, 'error');
                            enterChat();
                        });
                } else {
                    enterChat();
                }
            }).catch(function (e) { notify('Failed to start chat: ' + e.message, 'error'); });
    }

    function notify(msg, type) { if (window.showNotification) window.showNotification(msg, type); }

    // ===== Tab switching =====
    function switchTab(tab) {
        currentTab = tab;
        var detail = document.getElementById('academy-detail');
        var tabs = document.getElementById('academy-tabs');
        var stats = document.getElementById('academy-stats');
        if (detail) detail.style.display = 'none';
        if (tabs) tabs.style.display = 'flex';
        if (stats) stats.style.display = 'grid';
        document.querySelectorAll('#academy-tabs .btn-tab').forEach(function (b) { b.classList.toggle('active', b.getAttribute('data-tab') === tab); });
        document.querySelectorAll('.academy-tab-content').forEach(function (c) { c.style.display = c.id === 'academy-tab-' + tab ? 'block' : 'none'; });
        if (tab === 'paths') loadPaths();
        else if (tab === 'enrollments') loadEnrollments();
        else if (tab === 'progress') loadProgress();
        else if (tab === 'labs') loadLabs();
    }

    function refresh() { loadDashboard(); switchTab(currentTab); }

    function init() {
        if (loaded) return;
        loaded = true;
        loadDashboard();
        loadPaths();
    }

    var origSwitchPage = window.switchPage;
    if (typeof origSwitchPage === 'function') {
        window.switchPage = function (page) {
            origSwitchPage.apply(this, arguments);
            if (page === 'academy') init();
        };
    }

    // Exports
    window.academySwitchTab = switchTab;
    window.academyShowTabs = showTabs;
    window.academyOpenPath = openPath;
    window.academyOpenCourse = openCourse;
    window.academyOpenLesson = openLesson;
    window.academyOpenExercise = openExercise;
    window.academyBackToList = showTabs;
    window.academyEnroll = enroll;
    window.academyCreatePath = createPath;
    window.academyEditPath = editPath;
    window.academyDeletePath = deletePath;
    window.academyCreateCourse = createCourse;
    window.academyEditCourse = editCourse;
    window.academyDeleteCourse = deleteCourse;
    window.academyCreateLesson = createLesson;
    window.academyEditLesson = editLesson;
    window.academyDeleteLesson = deleteLesson;
    window.academyCreateExercise = createExercise;
    window.academyStartExercise = startExercise;
    window.academyStartAttempt = startAttempt;
    window.academySubmitExercise = submitExercise;
    window.academyCreateLab = createLab;
    window.academyEditLab = editLab;
    window.academyDeleteLab = deleteLab;
    window.academyLaunchLab = launchLab;
    window.academyStopLabInstance = stopLabInstance;
    window.academyRefresh = refresh;
    window.academyStartChat = function (title) {
        startLearningChat(title, 'I want to learn about ' + title + '. Teach me step by step, starting with the fundamentals and progressing to hands-on exercises. Use the knowledge base and available tools for practical demonstrations.');
    };
})();
