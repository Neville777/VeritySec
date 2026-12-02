(function () {
    'use strict';

    var DEFAULTS = {
        colors: ['#00ff41', '#00ff41', '#00ff41', '#00f0ff', '#ff00ff'],
        density: 50,
        lineDistance: 120,
        lineOpacity: 0.15,
        lineWidth: 0.5,
        speed: 0.4,
        radiusMin: 1.5,
        radiusMax: 3,
        mouseRepelRadius: 50,
        mouseRepelForce: 0.8,
        fpsThreshold: 30
    };

    var canvas = null;
    var ctx = null;
    var particles = [];
    var running = false;
    var rafId = null;
    var mouse = { x: -9999, y: -9999 };
    var lastFrameTime = 0;
    var frameBudget = 1000 / DEFAULTS.fpsThreshold;
    var config = Object.assign({}, DEFAULTS);
    var containerEl = null;
    var observer = null;

    function Particle(w, h) {
        this.x = Math.random() * w;
        this.y = Math.random() * h;
        this.vx = (Math.random() - 0.5) * config.speed;
        this.vy = (Math.random() - 0.5) * config.speed;
        this.radius = config.radiusMin + Math.random() * (config.radiusMax - config.radiusMin);
        this.color = config.colors[Math.floor(Math.random() * config.colors.length)];
        this.alpha = 0.4 + Math.random() * 0.5;
    }

    function createParticles() {
        particles = [];
        if (!canvas) return;
        var w = canvas.width;
        var h = canvas.height;
        for (var i = 0; i < config.density; i++) {
            particles.push(new Particle(w, h));
        }
    }

    function resizeCanvas() {
        if (!canvas || !containerEl) return;
        var rect = containerEl.getBoundingClientRect();
        var dpr = Math.min(window.devicePixelRatio || 1, 2);
        canvas.width = rect.width * dpr;
        canvas.height = rect.height * dpr;
        canvas.style.width = rect.width + 'px';
        canvas.style.height = rect.height + 'px';
        if (ctx) ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        createParticles();
    }

    function draw(now) {
        if (!running) return;
        rafId = requestAnimationFrame(draw);

        var delta = now - lastFrameTime;
        if (delta < frameBudget) return;
        lastFrameTime = now;

        if (!ctx || !canvas) return;
        var w = canvas.width / (Math.min(window.devicePixelRatio || 1, 2));
        var h = canvas.height / (Math.min(window.devicePixelRatio || 1, 2));

        ctx.clearRect(0, 0, w, h);

        var len = particles.length;
        for (var i = 0; i < len; i++) {
            var p = particles[i];

            var dx = p.x - mouse.x;
            var dy = p.y - mouse.y;
            var dist = Math.sqrt(dx * dx + dy * dy);
            if (dist < config.mouseRepelRadius && dist > 0) {
                var force = (config.mouseRepelRadius - dist) / config.mouseRepelRadius * config.mouseRepelForce;
                p.vx += (dx / dist) * force;
                p.vy += (dy / dist) * force;
            }

            var maxSpeed = config.speed * 2;
            if (p.vx > maxSpeed) p.vx = maxSpeed;
            if (p.vx < -maxSpeed) p.vx = -maxSpeed;
            if (p.vy > maxSpeed) p.vy = maxSpeed;
            if (p.vy < -maxSpeed) p.vy = -maxSpeed;

            p.vx *= 0.99;
            p.vy *= 0.99;

            p.x += p.vx;
            p.y += p.vy;

            if (p.x < -10) p.x = w + 10;
            if (p.x > w + 10) p.x = -10;
            if (p.y < -10) p.y = h + 10;
            if (p.y > h + 10) p.y = -10;
        }

        ctx.lineWidth = config.lineWidth;
        for (var i = 0; i < len; i++) {
            for (var j = i + 1; j < len; j++) {
                var a = particles[i];
                var b = particles[j];
                var ddx = a.x - b.x;
                var ddy = a.y - b.y;
                var d2 = ddx * ddx + ddy * ddy;
                var ld = config.lineDistance;
                if (d2 < ld * ld) {
                    var d = Math.sqrt(d2);
                    var opacity = (1 - d / ld) * config.lineOpacity;
                    ctx.strokeStyle = a.color.replace(')', ',' + opacity + ')').replace('rgb', 'rgba').replace('#', '');
                    ctx.strokeStyle = hexToRgba(a.color, opacity);
                    ctx.beginPath();
                    ctx.moveTo(a.x, a.y);
                    ctx.lineTo(b.x, b.y);
                    ctx.stroke();
                }
            }
        }

        for (var i = 0; i < len; i++) {
            var p = particles[i];
            ctx.beginPath();
            ctx.arc(p.x, p.y, p.radius, 0, Math.PI * 2);
            ctx.fillStyle = hexToRgba(p.color, p.alpha);
            ctx.fill();

            ctx.beginPath();
            ctx.arc(p.x, p.y, p.radius + 2, 0, Math.PI * 2);
            ctx.fillStyle = hexToRgba(p.color, p.alpha * 0.15);
            ctx.fill();
        }
    }

    function hexToRgba(hex, alpha) {
        if (hex.indexOf('rgba') === 0) return hex;
        if (hex.indexOf('rgb') === 0) {
            return hex.replace('rgb', 'rgba').replace(')', ',' + alpha + ')');
        }
        var r = parseInt(hex.slice(1, 3), 16);
        var g = parseInt(hex.slice(3, 5), 16);
        var b = parseInt(hex.slice(5, 7), 16);
        return 'rgba(' + r + ',' + g + ',' + b + ',' + alpha + ')';
    }

    function ensureCanvas() {
        if (canvas) return true;
        containerEl = document.querySelector('.chat-container');
        if (!containerEl) return false;

        canvas = document.createElement('canvas');
        canvas.id = 'particles-canvas';
        (document.querySelector('.chat-page-layout') || document.body).appendChild(canvas);
        ctx = canvas.getContext('2d');
        resizeCanvas();

        containerEl.addEventListener('mousemove', function (e) {
            var rect = containerEl.getBoundingClientRect();
            mouse.x = e.clientX - rect.left;
            mouse.y = e.clientY - rect.top;
        });
        containerEl.addEventListener('mouseleave', function () {
            mouse.x = -9999;
            mouse.y = -9999;
        });

        return true;
    }

    function start() {
        if (running) return;
        if (!ensureCanvas()) return;
        running = true;
        lastFrameTime = performance.now();
        rafId = requestAnimationFrame(draw);
    }

    function stop() {
        running = false;
        if (rafId) {
            cancelAnimationFrame(rafId);
            rafId = null;
        }
        if (ctx && canvas) {
            var dpr = Math.min(window.devicePixelRatio || 1, 2);
            ctx.clearRect(0, 0, canvas.width / dpr, canvas.height / dpr);
        }
    }

    function checkCyberMode() {
        if (document.body.classList.contains('cyber-mode')) {
            start();
        } else {
            stop();
        }
    }

    function setColors(arr) {
        if (Array.isArray(arr) && arr.length) {
            config.colors = arr;
            createParticles();
        }
    }

    function setDensity(n) {
        n = Math.max(10, Math.min(200, n | 0));
        config.density = n;
        createParticles();
    }

    function init() {
        observer = new MutationObserver(function (mutations) {
            for (var i = 0; i < mutations.length; i++) {
                if (mutations[i].attributeName === 'class') {
                    checkCyberMode();
                    break;
                }
            }
        });
        observer.observe(document.body, { attributes: true, attributeFilter: ['class'] });

        document.addEventListener('visibilitychange', function () {
            if (document.hidden) {
                if (running) {
                    cancelAnimationFrame(rafId);
                    rafId = null;
                }
            } else if (document.body.classList.contains('cyber-mode')) {
                if (running && !rafId) {
                    lastFrameTime = performance.now();
                    rafId = requestAnimationFrame(draw);
                }
            }
        });

        var resizeTimer;
        window.addEventListener('resize', function () {
            clearTimeout(resizeTimer);
            resizeTimer = setTimeout(function () {
                if (running) resizeCanvas();
            }, 200);
        });

        checkCyberMode();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }

    window.particlesBg = {
        start: start,
        stop: stop,
        setColors: setColors,
        setDensity: setDensity
    };
})();
