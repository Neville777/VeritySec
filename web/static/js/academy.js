(function () {
    'use strict';

    var currentTab = 'paths';
    var loaded = false;

    function api(method, path, body) {
        var opts = { method: method, headers: { 'Content-Type': 'application/json' } };
        var token = localStorage.getItem('auth_token');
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

    function difficultyBadge(d) {
        var colors = { beginner: '#22c55e', intermediate: '#f59e0b', advanced: '#ef4444', expert: '#a855f7' };
        var c = colors[(d || '').toLowerCase()] || 'var(--text-muted)';
        return '<span style="display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600;background:' + c + '22;color:' + c + ';">' + esc(d || 'Unknown') + '</span>';
    }

    function statCard(label, value, color) {
        return '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:16px;text-align:center;">' +
            '<div style="font-size:28px;font-weight:700;color:' + (color || 'var(--text-primary)') + ';">' + esc(String(value)) + '</div>' +
            '<div style="font-size:12px;color:var(--text-muted);margin-top:4px;">' + esc(label) + '</div></div>';
    }

    function loadDashboard() {
        api('GET', '/dashboard').then(function (d) {
            var el = document.getElementById('academy-stats');
            if (!el) return;
            var s = d.stats || {};
            el.innerHTML = statCard('Learning Paths', s.total_paths || 0, '#3b82f6') +
                statCard('Enrolled', s.total_enrollments || (d.enrollments || []).length || 0, '#22c55e') +
                statCard('Exercises Done', s.exercises_completed || 0, '#f59e0b') +
                statCard('Competencies', (d.competencies || []).length || 0, '#a855f7');
        }).catch(function () {
            var el = document.getElementById('academy-stats');
            if (el) el.innerHTML = statCard('Learning Paths', 0) + statCard('Enrolled', 0) + statCard('Exercises Done', 0) + statCard('Competencies', 0);
        });
    }

    function loadPaths() {
        var el = document.getElementById('academy-tab-paths');
        if (!el) return;
        el.innerHTML = '<div style="color:var(--text-muted);padding:20px;">Loading...</div>';
        api('GET', '/paths').then(function (d) {
            var paths = d.learning_paths || [];
            if (!paths.length) {
                el.innerHTML = '<div style="color:var(--text-muted);padding:40px;text-align:center;">' +
                    '<div style="font-size:48px;margin-bottom:12px;">&#128218;</div>' +
                    '<div style="font-size:15px;font-weight:600;margin-bottom:4px;">No learning paths yet</div>' +
                    '<div style="font-size:13px;">Create your first learning path to get started.</div>' +
                    '<button class="btn-primary" style="margin-top:16px;" onclick="academyCreatePath()">Create Learning Path</button></div>';
                return;
            }
            var html = '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:16px;">';
            paths.forEach(function (p) {
                var tags = [];
                try { tags = JSON.parse(p.tags_json || '[]'); } catch (e) {}
                html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:10px;padding:20px;cursor:pointer;transition:border-color .15s;" onclick="academyOpenPath(\'' + esc(p.id) + '\')" onmouseenter="this.style.borderColor=\'var(--accent-color)\'" onmouseleave="this.style.borderColor=\'var(--border-color)\'">';
                html += '<div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;">';
                html += '<span style="font-size:28px;">' + esc(p.icon || '📚') + '</span>';
                html += '<div><div style="font-weight:600;font-size:15px;">' + esc(p.title) + '</div>';
                html += '<div style="font-size:12px;color:var(--text-muted);">' + esc(p.category || '') + '</div></div></div>';
                html += '<div style="font-size:13px;color:var(--text-secondary);margin-bottom:12px;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;">' + esc(p.description) + '</div>';
                html += '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">';
                html += difficultyBadge(p.difficulty);
                if (p.estimated_hours) html += '<span style="font-size:12px;color:var(--text-muted);">' + p.estimated_hours + 'h</span>';
                if (p.course_count) html += '<span style="font-size:12px;color:var(--text-muted);">' + p.course_count + ' courses</span>';
                if (p.enrolled_count) html += '<span style="font-size:12px;color:var(--text-muted);">' + p.enrolled_count + ' enrolled</span>';
                html += '</div>';
                if (tags.length) {
                    html += '<div style="display:flex;gap:4px;flex-wrap:wrap;margin-top:8px;">';
                    tags.slice(0, 4).forEach(function (t) {
                        html += '<span style="font-size:11px;padding:2px 6px;border-radius:3px;background:var(--border-color);color:var(--text-secondary);">' + esc(t) + '</span>';
                    });
                    html += '</div>';
                }
                html += '</div>';
            });
            html += '</div>';
            html += '<div style="margin-top:16px;"><button class="btn-primary" onclick="academyCreatePath()">Create Learning Path</button></div>';
            el.innerHTML = html;
        }).catch(function (e) {
            el.innerHTML = '<div style="color:var(--danger-color);padding:20px;">Failed to load: ' + esc(e.message) + '</div>';
        });
    }

    function loadEnrollments() {
        var el = document.getElementById('academy-tab-enrollments');
        if (!el) return;
        el.innerHTML = '<div style="color:var(--text-muted);padding:20px;">Loading...</div>';
        api('GET', '/enrollments').then(function (d) {
            var items = d.enrollments || [];
            if (!items.length) {
                el.innerHTML = '<div style="color:var(--text-muted);padding:40px;text-align:center;">' +
                    '<div style="font-size:48px;margin-bottom:12px;">&#127891;</div>' +
                    '<div style="font-size:15px;font-weight:600;">No enrollments yet</div>' +
                    '<div style="font-size:13px;">Enroll in a learning path to start tracking progress.</div></div>';
                return;
            }
            var html = '<div style="display:flex;flex-direction:column;gap:10px;">';
            items.forEach(function (e) {
                var statusColors = { active: '#22c55e', completed: '#3b82f6', paused: '#f59e0b' };
                var sc = statusColors[e.status] || 'var(--text-muted)';
                html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:14px 18px;display:flex;justify-content:space-between;align-items:center;">';
                html += '<div><div style="font-weight:600;">' + esc(e.learning_path_id) + '</div>';
                html += '<div style="font-size:12px;color:var(--text-muted);">Enrolled: ' + esc((e.created_at || '').substring(0, 10)) + '</div></div>';
                html += '<span style="padding:3px 10px;border-radius:4px;font-size:12px;font-weight:600;background:' + sc + '22;color:' + sc + ';">' + esc(e.status || 'active') + '</span>';
                html += '</div>';
            });
            html += '</div>';
            el.innerHTML = html;
        }).catch(function (e) {
            el.innerHTML = '<div style="color:var(--danger-color);padding:20px;">Failed to load: ' + esc(e.message) + '</div>';
        });
    }

    function loadProgress() {
        var el = document.getElementById('academy-tab-progress');
        if (!el) return;
        el.innerHTML = '<div style="color:var(--text-muted);padding:20px;">Loading...</div>';
        api('GET', '/progress').then(function (d) {
            var items = d.progress || [];
            if (!items.length) {
                el.innerHTML = '<div style="color:var(--text-muted);padding:40px;text-align:center;">' +
                    '<div style="font-size:48px;margin-bottom:12px;">&#128200;</div>' +
                    '<div style="font-size:15px;font-weight:600;">No progress recorded</div>' +
                    '<div style="font-size:13px;">Complete exercises to track your learning progress.</div></div>';
                return;
            }
            var html = '<table style="width:100%;border-collapse:collapse;font-size:13px;">';
            html += '<thead><tr style="border-bottom:2px solid var(--border-color);text-align:left;">';
            html += '<th style="padding:8px;">Exercise</th><th style="padding:8px;">Status</th><th style="padding:8px;">Score</th><th style="padding:8px;">Attempts</th><th style="padding:8px;">Last Updated</th></tr></thead><tbody>';
            items.forEach(function (p) {
                var statusColors = { not_started: 'var(--text-muted)', in_progress: '#f59e0b', completed: '#22c55e', failed: '#ef4444' };
                var sc = statusColors[p.status] || 'var(--text-muted)';
                html += '<tr style="border-bottom:1px solid var(--border-color);">';
                html += '<td style="padding:8px;">' + esc(p.exercise_id) + '</td>';
                html += '<td style="padding:8px;"><span style="color:' + sc + ';font-weight:600;">' + esc(p.status) + '</span></td>';
                html += '<td style="padding:8px;">' + (p.score != null ? p.score + '%' : '-') + '</td>';
                html += '<td style="padding:8px;">' + (p.attempts || 0) + '</td>';
                html += '<td style="padding:8px;color:var(--text-muted);">' + esc((p.updated_at || '').substring(0, 10)) + '</td>';
                html += '</tr>';
            });
            html += '</tbody></table>';
            el.innerHTML = html;
        }).catch(function (e) {
            el.innerHTML = '<div style="color:var(--danger-color);padding:20px;">Failed to load: ' + esc(e.message) + '</div>';
        });
    }

    function loadLabs() {
        var el = document.getElementById('academy-tab-labs');
        if (!el) return;
        el.innerHTML = '<div style="color:var(--text-muted);padding:20px;">Loading...</div>';
        api('GET', '/labs').then(function (d) {
            var labs = d.labs || [];
            if (!labs.length) {
                el.innerHTML = '<div style="color:var(--text-muted);padding:40px;text-align:center;">' +
                    '<div style="font-size:48px;margin-bottom:12px;">&#129514;</div>' +
                    '<div style="font-size:15px;font-weight:600;">No labs configured</div>' +
                    '<div style="font-size:13px;">Labs provide sandboxed environments for hands-on practice.</div>' +
                    '<button class="btn-primary" style="margin-top:16px;" onclick="academyCreateLab()">Create Lab</button></div>';
                return;
            }
            var html = '<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px;">';
            labs.forEach(function (l) {
                html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:16px;">';
                html += '<div style="font-weight:600;margin-bottom:4px;">' + esc(l.title) + '</div>';
                html += '<div style="font-size:12px;color:var(--text-muted);margin-bottom:8px;">' + esc(l.description || '') + '</div>';
                html += '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">';
                if (l.image) html += '<span style="font-size:11px;padding:2px 6px;border-radius:3px;background:var(--border-color);">' + esc(l.image) + '</span>';
                if (l.duration_minutes) html += '<span style="font-size:11px;color:var(--text-muted);">' + l.duration_minutes + ' min</span>';
                html += '</div>';
                html += '<button class="btn-primary btn-small" style="margin-top:10px;" onclick="academyLaunchLab(\'' + esc(l.id) + '\')">Launch</button>';
                html += '</div>';
            });
            html += '</div>';
            html += '<div style="margin-top:16px;"><button class="btn-secondary" onclick="academyCreateLab()">Create Lab</button></div>';
            el.innerHTML = html;
        }).catch(function (e) {
            el.innerHTML = '<div style="color:var(--danger-color);padding:20px;">Failed to load: ' + esc(e.message) + '</div>';
        });
    }

    function openPath(id) {
        var detail = document.getElementById('academy-detail');
        var tabs = document.getElementById('academy-tabs');
        var contents = document.querySelectorAll('.academy-tab-content');
        if (!detail) return;
        contents.forEach(function (c) { c.style.display = 'none'; });
        if (tabs) tabs.style.display = 'none';
        detail.style.display = 'block';
        detail.innerHTML = '<div style="color:var(--text-muted);padding:20px;">Loading...</div>';

        Promise.all([
            api('GET', '/paths/' + id),
            api('GET', '/paths/' + id + '/courses')
        ]).then(function (results) {
            var lp = results[0].learning_path || results[0];
            var courses = results[1].courses || [];
            var html = '<div style="margin-bottom:16px;">';
            html += '<button class="btn-secondary btn-small" onclick="academyBackToList()" style="margin-bottom:12px;">&larr; Back to paths</button>';
            html += '<div style="display:flex;align-items:center;gap:12px;margin-bottom:8px;">';
            html += '<span style="font-size:36px;">' + esc(lp.icon || '📚') + '</span>';
            html += '<div><h3 style="margin:0;">' + esc(lp.title) + '</h3>';
            html += '<span style="font-size:13px;color:var(--text-muted);">' + esc(lp.category || '') + ' &middot; ' + (lp.estimated_hours || '?') + ' hours</span></div></div>';
            html += '<p style="font-size:14px;color:var(--text-secondary);margin:8px 0 12px;">' + esc(lp.description) + '</p>';
            html += difficultyBadge(lp.difficulty);
            html += ' <button class="btn-primary btn-small" style="margin-left:8px;" onclick="academyEnroll(\'' + esc(id) + '\')">Enroll</button>';
            html += ' <button class="btn-secondary btn-small" style="margin-left:4px;" onclick="academyStartChat(\'' + esc(lp.title).replace(/'/g, "\\'") + '\')">Start Learning Chat</button>';
            html += '</div>';

            if (courses.length) {
                html += '<h4 style="margin-bottom:10px;">Courses (' + courses.length + ')</h4>';
                html += '<div style="display:flex;flex-direction:column;gap:10px;">';
                courses.forEach(function (c, i) {
                    html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:14px 18px;cursor:pointer;" onclick="academyOpenCourse(\'' + esc(c.id) + '\')">';
                    html += '<div style="display:flex;justify-content:space-between;align-items:center;">';
                    html += '<div><span style="color:var(--text-muted);font-size:12px;margin-right:8px;">#' + (i + 1) + '</span>';
                    html += '<strong>' + esc(c.title) + '</strong></div>';
                    html += '<div style="display:flex;gap:8px;align-items:center;">';
                    html += difficultyBadge(c.difficulty);
                    if (c.estimated_minutes) html += '<span style="font-size:12px;color:var(--text-muted);">' + c.estimated_minutes + ' min</span>';
                    if (c.lesson_count) html += '<span style="font-size:12px;color:var(--text-muted);">' + c.lesson_count + ' lessons</span>';
                    html += '</div></div>';
                    if (c.description) html += '<div style="font-size:13px;color:var(--text-secondary);margin-top:4px;">' + esc(c.description) + '</div>';
                    html += '</div>';
                });
                html += '</div>';
            } else {
                html += '<div style="color:var(--text-muted);padding:20px;text-align:center;">No courses in this path yet.</div>';
            }
            detail.innerHTML = html;
        }).catch(function (e) {
            detail.innerHTML = '<div style="color:var(--danger-color);padding:20px;">Failed to load path: ' + esc(e.message) + '</div>' +
                '<button class="btn-secondary btn-small" onclick="academyBackToList()">Back</button>';
        });
    }

    function openCourse(id) {
        var detail = document.getElementById('academy-detail');
        if (!detail) return;
        detail.innerHTML = '<div style="color:var(--text-muted);padding:20px;">Loading course...</div>';

        Promise.all([
            api('GET', '/courses/' + id),
            api('GET', '/courses/' + id + '/lessons')
        ]).then(function (results) {
            var course = results[0].course || results[0];
            var lessons = results[1].lessons || [];
            var objectives = [];
            try { objectives = JSON.parse(course.objectives_json || '[]'); } catch (e) {}

            var html = '<button class="btn-secondary btn-small" onclick="academyOpenPath(\'' + esc(course.learning_path_id) + '\')" style="margin-bottom:12px;">&larr; Back to path</button>';
            html += '<h3 style="margin:0 0 4px;">' + esc(course.title) + '</h3>';
            html += '<p style="font-size:14px;color:var(--text-secondary);margin:4px 0 12px;">' + esc(course.description) + '</p>';
            html += '<div style="display:flex;gap:8px;align-items:center;margin-bottom:16px;">';
            html += difficultyBadge(course.difficulty);
            if (course.estimated_minutes) html += '<span style="font-size:12px;color:var(--text-muted);">' + course.estimated_minutes + ' min</span>';
            html += '</div>';

            html += '<button class="btn-primary btn-small" onclick="academyStartChat(\'' + esc(course.title).replace(/'/g, "\\'") + '\')">Start Learning Chat</button>';
            html += '</div>';

            if (objectives.length) {
                html += '<div style="margin-bottom:16px;"><strong style="font-size:13px;">Objectives:</strong><ul style="margin:4px 0;padding-left:20px;">';
                objectives.forEach(function (o) { html += '<li style="font-size:13px;color:var(--text-secondary);">' + esc(o) + '</li>'; });
                html += '</ul></div>';
            }

            if (lessons.length) {
                html += '<h4 style="margin-bottom:10px;">Lessons (' + lessons.length + ')</h4>';
                html += '<div style="display:flex;flex-direction:column;gap:8px;">';
                lessons.forEach(function (l, i) {
                    html += '<div style="background:var(--card-bg);border:1px solid var(--border-color);border-radius:8px;padding:12px 16px;">';
                    html += '<div style="display:flex;justify-content:space-between;align-items:center;">';
                    html += '<div><span style="color:var(--text-muted);font-size:12px;margin-right:8px;">' + (i + 1) + '.</span>';
                    html += '<strong style="font-size:14px;">' + esc(l.title) + '</strong></div>';
                    if (l.estimated_minutes) html += '<span style="font-size:12px;color:var(--text-muted);">' + l.estimated_minutes + ' min</span>';
                    html += '</div>';
                    if (l.description) html += '<div style="font-size:13px;color:var(--text-secondary);margin-top:4px;">' + esc(l.description) + '</div>';
                    if (l.content) html += '<div style="font-size:13px;color:var(--text-primary);margin-top:8px;white-space:pre-wrap;max-height:200px;overflow:auto;padding:8px;background:var(--bg-secondary);border-radius:4px;">' + esc(l.content) + '</div>';
                    html += '</div>';
                });
                html += '</div>';
            } else {
                html += '<div style="color:var(--text-muted);padding:20px;text-align:center;">No lessons in this course yet.</div>';
            }
            detail.innerHTML = html;
        }).catch(function (e) {
            detail.innerHTML = '<div style="color:var(--danger-color);padding:20px;">Failed to load course: ' + esc(e.message) + '</div>';
        });
    }

    function backToList() {
        var detail = document.getElementById('academy-detail');
        var tabs = document.getElementById('academy-tabs');
        if (detail) detail.style.display = 'none';
        if (tabs) tabs.style.display = 'flex';
        switchTab(currentTab);
    }

    function switchTab(tab) {
        currentTab = tab;
        var detail = document.getElementById('academy-detail');
        if (detail) detail.style.display = 'none';
        var tabs = document.getElementById('academy-tabs');
        if (tabs) tabs.style.display = 'flex';

        document.querySelectorAll('#academy-tabs .btn-tab').forEach(function (b) {
            b.classList.toggle('active', b.getAttribute('data-tab') === tab);
        });
        document.querySelectorAll('.academy-tab-content').forEach(function (c) {
            c.style.display = c.id === 'academy-tab-' + tab ? 'block' : 'none';
        });

        if (tab === 'paths') loadPaths();
        else if (tab === 'enrollments') loadEnrollments();
        else if (tab === 'progress') loadProgress();
        else if (tab === 'labs') loadLabs();
    }

    function enroll(pathId) {
        api('POST', '/paths/' + pathId + '/enroll', {}).then(function () {
            if (window.showNotification) window.showNotification('Enrolled successfully', 'success');
            openPath(pathId);
        }).catch(function (e) {
            if (window.showNotification) window.showNotification('Enroll failed: ' + e.message, 'error');
        });
    }

    function createPath() {
        var title = prompt('Learning path title:');
        if (!title) return;
        api('POST', '/paths', {
            title: title,
            slug: title.toLowerCase().replace(/[^a-z0-9]+/g, '-'),
            description: '',
            difficulty: 'beginner',
            category: 'General',
            icon: '📚',
            published: true
        }).then(function () {
            loadPaths();
            if (window.showNotification) window.showNotification('Learning path created', 'success');
        }).catch(function (e) {
            if (window.showNotification) window.showNotification('Failed: ' + e.message, 'error');
        });
    }

    function createLab() {
        var title = prompt('Lab title:');
        if (!title) return;
        api('POST', '/labs', {
            title: title,
            description: '',
            image: 'veritysec-tools:latest',
            duration_minutes: 60,
            published: true
        }).then(function () {
            loadLabs();
            if (window.showNotification) window.showNotification('Lab created', 'success');
        }).catch(function (e) {
            if (window.showNotification) window.showNotification('Failed: ' + e.message, 'error');
        });
    }

    function launchLab(labId) {
        api('POST', '/lab-instances', { lab_id: labId }).then(function (d) {
            if (window.showNotification) window.showNotification('Lab instance launched', 'success');
        }).catch(function (e) {
            if (window.showNotification) window.showNotification('Launch failed: ' + e.message, 'error');
        });
    }

    function startLearningChat(title, prompt) {
        var token = localStorage.getItem('auth_token');
        var headers = { 'Content-Type': 'application/json' };
        if (token) headers['Authorization'] = 'Bearer ' + token;
        fetch('/api/conversations', { method: 'POST', headers: headers, body: JSON.stringify({ title: 'Learn: ' + title }) })
            .then(function (r) { return r.json(); })
            .then(function (conv) {
                if (typeof switchPage === 'function') switchPage('chat');
                if (typeof loadConversation === 'function') loadConversation(conv.id);
                setTimeout(function () {
                    var input = document.getElementById('chat-input');
                    if (input) {
                        input.value = prompt;
                        if (typeof adjustTextareaHeight === 'function') adjustTextareaHeight(input);
                    }
                }, 300);
            }).catch(function (e) {
                if (window.showNotification) window.showNotification('Failed to start chat: ' + e.message, 'error');
            });
    }

    function refresh() {
        loadDashboard();
        switchTab(currentTab);
    }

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

    window.academySwitchTab = switchTab;
    window.academyOpenPath = openPath;
    window.academyOpenCourse = openCourse;
    window.academyBackToList = backToList;
    window.academyEnroll = enroll;
    window.academyCreatePath = createPath;
    window.academyCreateLab = createLab;
    window.academyLaunchLab = launchLab;
    window.academyRefresh = refresh;
    window.academyStartChat = function (title) {
        startLearningChat(title, 'I want to learn about ' + title + '. Teach me step by step, starting with the fundamentals and progressing to hands-on exercises. Use the knowledge base and available tools for practical demonstrations.');
    };
})();
