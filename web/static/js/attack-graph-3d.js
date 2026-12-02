/**
 * Attack Graph 3D — Three.js network visualization
 * Shows hosts, services, vulnerabilities, and attack paths as an interactive 3D graph.
 * Lazy-loads Three.js from CDN only when first opened.
 */
(function () {
    'use strict';

    var THREE;
    var OrbitControls;
    var loaded = false;
    var container = null;
    var scene, camera, renderer, controls;
    var animFrameId = null;
    var nodes = [];
    var edges = [];
    var nodeMap = {};
    var nodeMeshes = [];
    var edgeLines = [];
    var edgeParticles = [];
    var raycaster, mouse;
    var hoveredNode = null;
    var isDragging = false;
    var dragOffset = { x: 0, y: 0 };
    var panelPos = { x: null, y: null };
    var isFullscreen = false;

    var NODE_TYPES = {
        host:          { color: 0x3b82f6, label: 'Host',          shape: 'sphere',  size: 1.0 },
        service:       { color: 0x8b5cf6, label: 'Service',       shape: 'box',     size: 0.7 },
        vulnerability: { color: 0xef4444, label: 'Vulnerability', shape: 'octa',    size: 0.8 },
        credential:    { color: 0xf59e0b, label: 'Credential',    shape: 'torus',   size: 0.6 },
        domain:        { color: 0x06b6d4, label: 'Domain',        shape: 'sphere',  size: 1.2 },
        network:       { color: 0x10b981, label: 'Network',       shape: 'icosa',   size: 0.9 },
        file:          { color: 0xd946ef, label: 'File',          shape: 'box',     size: 0.5 },
        user:          { color: 0xfbbf24, label: 'User',          shape: 'sphere',  size: 0.6 }
    };

    var EDGE_TYPES = {
        scan:       { color: 0x3b82f6, width: 1, label: 'Scanned' },
        exploit:    { color: 0xef4444, width: 2, label: 'Exploited' },
        access:     { color: 0xf59e0b, width: 1.5, label: 'Access' },
        lateral:    { color: 0x8b5cf6, width: 2, label: 'Lateral' },
        discovery:  { color: 0x10b981, width: 1, label: 'Discovered' },
        contains:   { color: 0x64748b, width: 0.5, label: 'Contains' }
    };

    var CYBER_COLORS = {
        host:          0x00ff88,
        service:       0x00ccff,
        vulnerability: 0xff0055,
        credential:    0xffcc00,
        domain:        0x00ffcc,
        network:       0x00ff88,
        file:          0xff00ff,
        user:          0xffff00
    };

    // --- Lazy-load Three.js ---
    function loadThreeJS(cb) {
        if (loaded) return cb();
        var script = document.createElement('script');
        script.src = 'https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js';
        script.onload = function () {
            THREE = window.THREE;
            // Load OrbitControls inline since r128 CDN doesn't have a separate module
            loadOrbitControls(function () {
                loaded = true;
                cb();
            });
        };
        document.head.appendChild(script);
    }

    function loadOrbitControls(cb) {
        // Inline OrbitControls for r128
        var script = document.createElement('script');
        script.src = 'https://cdn.jsdelivr.net/npm/three@0.128.0/examples/js/controls/OrbitControls.js';
        script.onload = function () {
            OrbitControls = THREE.OrbitControls;
            cb();
        };
        document.head.appendChild(script);
    }

    // --- DOM Setup ---
    function createContainer() {
        if (container) return;
        container = document.createElement('div');
        container.className = 'attack-graph-container';
        container.innerHTML =
            '<div class="attack-graph-header">' +
                '<div class="attack-graph-title">' +
                    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">' +
                        '<circle cx="12" cy="5" r="3"/><circle cx="5" cy="19" r="3"/><circle cx="19" cy="19" r="3"/>' +
                        '<line x1="12" y1="8" x2="5" y2="16"/><line x1="12" y1="8" x2="19" y2="16"/>' +
                    '</svg>' +
                    '3D Attack Graph' +
                '</div>' +
                '<div class="attack-graph-controls">' +
                    '<button class="ag-btn-reset" title="Reset view">R</button>' +
                    '<button class="ag-btn-layout" title="Re-layout">L</button>' +
                    '<button class="ag-btn-fullscreen" title="Fullscreen">F</button>' +
                    '<button class="ag-btn-clear" title="Clear graph">C</button>' +
                    '<button class="ag-btn-close" title="Close">×</button>' +
                '</div>' +
            '</div>' +
            '<div class="attack-graph-canvas-wrap">' +
                '<div class="attack-graph-legend"></div>' +
                '<div class="attack-graph-tooltip"></div>' +
                '<div class="attack-graph-stats"></div>' +
            '</div>';

        document.body.appendChild(container);

        // Event bindings
        var header = container.querySelector('.attack-graph-header');
        header.addEventListener('mousedown', startDrag);

        container.querySelector('.ag-btn-close').addEventListener('click', hide);
        container.querySelector('.ag-btn-reset').addEventListener('click', resetCamera);
        container.querySelector('.ag-btn-layout').addEventListener('click', reLayout);
        container.querySelector('.ag-btn-fullscreen').addEventListener('click', toggleFullscreen);
        container.querySelector('.ag-btn-clear').addEventListener('click', clearGraph);

        buildLegend();

        var ro = new ResizeObserver(function () { onResize(); });
        ro.observe(container);
    }

    function buildLegend() {
        var legend = container.querySelector('.attack-graph-legend');
        var html = '';
        var shown = ['host', 'service', 'vulnerability', 'credential', 'domain'];
        shown.forEach(function (key) {
            var t = NODE_TYPES[key];
            var c = '#' + t.color.toString(16).padStart(6, '0');
            html += '<div class="attack-graph-legend-item">' +
                '<div class="attack-graph-legend-dot" style="background:' + c + '"></div>' +
                t.label + '</div>';
        });
        legend.innerHTML = html;
    }

    // --- Three.js Scene ---
    function initScene() {
        if (scene) return;
        var wrap = container.querySelector('.attack-graph-canvas-wrap');
        var w = wrap.clientWidth;
        var h = wrap.clientHeight;

        scene = new THREE.Scene();
        scene.background = new THREE.Color(0x060a13);
        scene.fog = new THREE.FogExp2(0x060a13, 0.012);

        camera = new THREE.PerspectiveCamera(60, w / h, 0.1, 500);
        camera.position.set(0, 15, 30);

        renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false });
        renderer.setSize(w, h);
        renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
        wrap.appendChild(renderer.domElement);

        controls = new OrbitControls(camera, renderer.domElement);
        controls.enableDamping = true;
        controls.dampingFactor = 0.08;
        controls.minDistance = 5;
        controls.maxDistance = 100;
        controls.autoRotate = true;
        controls.autoRotateSpeed = 0.3;

        // Ambient + directional lighting
        scene.add(new THREE.AmbientLight(0x334455, 0.6));
        var dirLight = new THREE.DirectionalLight(0xffffff, 0.8);
        dirLight.position.set(10, 20, 15);
        scene.add(dirLight);
        var pointLight = new THREE.PointLight(0xf97316, 0.4, 60);
        pointLight.position.set(-10, 10, -10);
        scene.add(pointLight);

        // Grid
        var gridHelper = new THREE.GridHelper(80, 40, 0x1a2744, 0x0f1b30);
        gridHelper.position.y = -10;
        scene.add(gridHelper);

        // Raycaster for hover
        raycaster = new THREE.Raycaster();
        mouse = new THREE.Vector2();
        renderer.domElement.addEventListener('mousemove', onMouseMove);
        renderer.domElement.addEventListener('click', onMouseClick);

        animate();
    }

    function animate() {
        animFrameId = requestAnimationFrame(animate);
        if (!renderer || !scene || !camera) return;

        controls.update();
        simulateForces();
        updateEdgePositions();
        animateEdgeParticles();
        updateNodeGlow();

        renderer.render(scene, camera);
        updateStats();
    }

    // --- Force-directed layout ---
    var SIM_STEPS = 1;
    var REPULSION = 50;
    var SPRING_K = 0.02;
    var SPRING_REST = 8;
    var DAMPING = 0.92;
    var CENTER_PULL = 0.001;

    function simulateForces() {
        if (nodes.length < 2) return;
        for (var s = 0; s < SIM_STEPS; s++) {
            // Repulsion between all node pairs
            for (var i = 0; i < nodes.length; i++) {
                for (var j = i + 1; j < nodes.length; j++) {
                    var a = nodes[i], b = nodes[j];
                    var dx = a.pos.x - b.pos.x;
                    var dy = a.pos.y - b.pos.y;
                    var dz = a.pos.z - b.pos.z;
                    var distSq = dx * dx + dy * dy + dz * dz + 0.01;
                    var dist = Math.sqrt(distSq);
                    var force = REPULSION / distSq;
                    var fx = (dx / dist) * force;
                    var fy = (dy / dist) * force;
                    var fz = (dz / dist) * force;
                    a.vel.x += fx; a.vel.y += fy; a.vel.z += fz;
                    b.vel.x -= fx; b.vel.y -= fy; b.vel.z -= fz;
                }
            }
            // Spring forces along edges
            for (var e = 0; e < edges.length; e++) {
                var edge = edges[e];
                var src = nodeMap[edge.source];
                var tgt = nodeMap[edge.target];
                if (!src || !tgt) continue;
                var dx2 = tgt.pos.x - src.pos.x;
                var dy2 = tgt.pos.y - src.pos.y;
                var dz2 = tgt.pos.z - src.pos.z;
                var dist2 = Math.sqrt(dx2 * dx2 + dy2 * dy2 + dz2 * dz2) + 0.01;
                var displacement = dist2 - SPRING_REST;
                var sf = SPRING_K * displacement;
                var sfx = (dx2 / dist2) * sf;
                var sfy = (dy2 / dist2) * sf;
                var sfz = (dz2 / dist2) * sf;
                src.vel.x += sfx; src.vel.y += sfy; src.vel.z += sfz;
                tgt.vel.x -= sfx; tgt.vel.y -= sfy; tgt.vel.z -= sfz;
            }
            // Center pull + apply velocity
            for (var k = 0; k < nodes.length; k++) {
                var n = nodes[k];
                n.vel.x -= n.pos.x * CENTER_PULL;
                n.vel.y -= n.pos.y * CENTER_PULL;
                n.vel.z -= n.pos.z * CENTER_PULL;
                n.vel.x *= DAMPING;
                n.vel.y *= DAMPING;
                n.vel.z *= DAMPING;
                // Clamp velocity
                var speed = Math.sqrt(n.vel.x * n.vel.x + n.vel.y * n.vel.y + n.vel.z * n.vel.z);
                if (speed > 2) {
                    n.vel.x = (n.vel.x / speed) * 2;
                    n.vel.y = (n.vel.y / speed) * 2;
                    n.vel.z = (n.vel.z / speed) * 2;
                }
                n.pos.x += n.vel.x;
                n.pos.y += n.vel.y;
                n.pos.z += n.vel.z;
                if (n.mesh) {
                    n.mesh.position.set(n.pos.x, n.pos.y, n.pos.z);
                }
            }
        }
    }

    // --- Node management ---
    function addNode(id, type, label, detail) {
        if (nodeMap[id]) return nodeMap[id];
        var typeDef = NODE_TYPES[type] || NODE_TYPES.host;
        var isCyber = document.body.classList.contains('cyber-mode');
        var color = isCyber ? (CYBER_COLORS[type] || typeDef.color) : typeDef.color;

        var geometry;
        var size = typeDef.size;
        switch (typeDef.shape) {
            case 'box':
                geometry = new THREE.BoxGeometry(size, size, size);
                break;
            case 'octa':
                geometry = new THREE.OctahedronGeometry(size * 0.7);
                break;
            case 'torus':
                geometry = new THREE.TorusGeometry(size * 0.5, size * 0.2, 8, 16);
                break;
            case 'icosa':
                geometry = new THREE.IcosahedronGeometry(size * 0.7);
                break;
            default:
                geometry = new THREE.SphereGeometry(size * 0.6, 16, 12);
        }

        var material = new THREE.MeshPhongMaterial({
            color: color,
            emissive: color,
            emissiveIntensity: 0.3,
            shininess: 60,
            transparent: true,
            opacity: 0.9
        });

        var mesh = new THREE.Mesh(geometry, material);
        // Random initial position
        var spread = 15;
        var pos = {
            x: (Math.random() - 0.5) * spread,
            y: (Math.random() - 0.5) * spread,
            z: (Math.random() - 0.5) * spread
        };
        mesh.position.set(pos.x, pos.y, pos.z);
        mesh.userData = { nodeId: id, type: type, label: label, detail: detail || '' };
        scene.add(mesh);
        nodeMeshes.push(mesh);

        // Glow sprite
        var spriteMat = new THREE.SpriteMaterial({
            map: createGlowTexture(color),
            blending: THREE.AdditiveBlending,
            transparent: true,
            opacity: 0.4
        });
        var sprite = new THREE.Sprite(spriteMat);
        sprite.scale.set(size * 3, size * 3, 1);
        mesh.add(sprite);

        // Label sprite
        var labelSprite = createTextSprite(label || id, color);
        labelSprite.position.set(0, size + 0.8, 0);
        mesh.add(labelSprite);

        var node = {
            id: id,
            type: type,
            label: label || id,
            detail: detail || '',
            mesh: mesh,
            pos: pos,
            vel: { x: 0, y: 0, z: 0 },
            age: 0
        };
        nodes.push(node);
        nodeMap[id] = node;
        return node;
    }

    function addEdge(sourceId, targetId, type) {
        type = type || 'discovery';
        var key = sourceId + '->' + targetId + ':' + type;
        for (var i = 0; i < edges.length; i++) {
            if (edges[i].key === key) return edges[i];
        }

        var src = nodeMap[sourceId];
        var tgt = nodeMap[targetId];
        if (!src || !tgt) return null;

        var edgeDef = EDGE_TYPES[type] || EDGE_TYPES.discovery;
        var isCyber = document.body.classList.contains('cyber-mode');
        var color = isCyber ? 0x00ff88 : edgeDef.color;

        var lineGeo = new THREE.BufferGeometry();
        var positions = new Float32Array(6);
        lineGeo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
        var lineMat = new THREE.LineBasicMaterial({
            color: color,
            transparent: true,
            opacity: 0.5,
            linewidth: edgeDef.width
        });
        var line = new THREE.Line(lineGeo, lineMat);
        scene.add(line);
        edgeLines.push(line);

        // Animated particle along edge
        var particleGeo = new THREE.SphereGeometry(0.15, 6, 4);
        var particleMat = new THREE.MeshBasicMaterial({
            color: color,
            transparent: true,
            opacity: 0.8
        });
        var particle = new THREE.Mesh(particleGeo, particleMat);
        scene.add(particle);

        var edge = {
            key: key,
            source: sourceId,
            target: targetId,
            type: type,
            line: line,
            particle: particle,
            t: Math.random() // animation progress 0..1
        };
        edges.push(edge);
        edgeParticles.push(edge);
        return edge;
    }

    function updateEdgePositions() {
        for (var i = 0; i < edges.length; i++) {
            var e = edges[i];
            var src = nodeMap[e.source];
            var tgt = nodeMap[e.target];
            if (!src || !tgt) continue;
            var posArr = e.line.geometry.attributes.position.array;
            posArr[0] = src.pos.x; posArr[1] = src.pos.y; posArr[2] = src.pos.z;
            posArr[3] = tgt.pos.x; posArr[4] = tgt.pos.y; posArr[5] = tgt.pos.z;
            e.line.geometry.attributes.position.needsUpdate = true;
        }
    }

    function animateEdgeParticles() {
        var speed = 0.005;
        for (var i = 0; i < edgeParticles.length; i++) {
            var e = edgeParticles[i];
            var src = nodeMap[e.source];
            var tgt = nodeMap[e.target];
            if (!src || !tgt) continue;
            e.t = (e.t + speed) % 1;
            e.particle.position.set(
                src.pos.x + (tgt.pos.x - src.pos.x) * e.t,
                src.pos.y + (tgt.pos.y - src.pos.y) * e.t,
                src.pos.z + (tgt.pos.z - src.pos.z) * e.t
            );
        }
    }

    function updateNodeGlow() {
        var time = Date.now() * 0.001;
        for (var i = 0; i < nodes.length; i++) {
            var n = nodes[i];
            n.age++;
            if (n.mesh && n.mesh.material) {
                // Pulse new nodes
                if (n.age < 120) {
                    n.mesh.material.emissiveIntensity = 0.3 + Math.sin(time * 6) * 0.3;
                } else {
                    n.mesh.material.emissiveIntensity = 0.2 + Math.sin(time * 1.5 + i) * 0.1;
                }
            }
        }
    }

    // --- Texture generators ---
    function createGlowTexture(color) {
        var canvas = document.createElement('canvas');
        canvas.width = 64;
        canvas.height = 64;
        var ctx = canvas.getContext('2d');
        var r = ((color >> 16) & 255);
        var g = ((color >> 8) & 255);
        var b = (color & 255);
        var gradient = ctx.createRadialGradient(32, 32, 0, 32, 32, 32);
        gradient.addColorStop(0, 'rgba(' + r + ',' + g + ',' + b + ',0.6)');
        gradient.addColorStop(0.4, 'rgba(' + r + ',' + g + ',' + b + ',0.2)');
        gradient.addColorStop(1, 'rgba(' + r + ',' + g + ',' + b + ',0)');
        ctx.fillStyle = gradient;
        ctx.fillRect(0, 0, 64, 64);
        var tex = new THREE.CanvasTexture(canvas);
        return tex;
    }

    function createTextSprite(text, color) {
        var canvas = document.createElement('canvas');
        canvas.width = 256;
        canvas.height = 64;
        var ctx = canvas.getContext('2d');
        ctx.font = 'bold 20px JetBrains Mono, monospace';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        // Outline
        ctx.strokeStyle = 'rgba(0,0,0,0.8)';
        ctx.lineWidth = 4;
        ctx.strokeText(text.substring(0, 20), 128, 32);
        // Fill
        var r = ((color >> 16) & 255);
        var g = ((color >> 8) & 255);
        var b = (color & 255);
        ctx.fillStyle = 'rgb(' + r + ',' + g + ',' + b + ')';
        ctx.fillText(text.substring(0, 20), 128, 32);

        var tex = new THREE.CanvasTexture(canvas);
        var mat = new THREE.SpriteMaterial({
            map: tex,
            transparent: true,
            depthTest: false
        });
        var sprite = new THREE.Sprite(mat);
        sprite.scale.set(4, 1, 1);
        return sprite;
    }

    // --- Interaction ---
    function onMouseMove(e) {
        var rect = renderer.domElement.getBoundingClientRect();
        mouse.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
        mouse.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;

        raycaster.setFromCamera(mouse, camera);
        var intersects = raycaster.intersectObjects(nodeMeshes);

        var tooltip = container.querySelector('.attack-graph-tooltip');
        if (intersects.length > 0) {
            var obj = intersects[0].object;
            var data = obj.userData;
            if (data && data.nodeId) {
                hoveredNode = data;
                tooltip.innerHTML =
                    '<div class="attack-graph-tooltip-type">' + (data.type || 'unknown') + '</div>' +
                    '<div class="attack-graph-tooltip-title">' + (data.label || data.nodeId) + '</div>' +
                    (data.detail ? '<div class="attack-graph-tooltip-detail">' + data.detail + '</div>' : '');
                tooltip.classList.add('visible');
                tooltip.style.left = (e.clientX - rect.left + 10) + 'px';
                tooltip.style.top = (e.clientY - rect.top - 10) + 'px';
                renderer.domElement.style.cursor = 'pointer';
                // Highlight
                obj.material.emissiveIntensity = 0.8;
            }
        } else {
            if (hoveredNode) {
                tooltip.classList.remove('visible');
                renderer.domElement.style.cursor = 'default';
                hoveredNode = null;
            }
        }
    }

    function onMouseClick(e) {
        if (!hoveredNode) return;
        controls.autoRotate = !controls.autoRotate;
    }

    // --- Panel drag ---
    function startDrag(e) {
        if (isFullscreen) return;
        isDragging = true;
        var rect = container.getBoundingClientRect();
        dragOffset.x = e.clientX - rect.left;
        dragOffset.y = e.clientY - rect.top;
        document.addEventListener('mousemove', onDrag);
        document.addEventListener('mouseup', stopDrag);
    }
    function onDrag(e) {
        if (!isDragging) return;
        var x = e.clientX - dragOffset.x;
        var y = e.clientY - dragOffset.y;
        container.style.left = x + 'px';
        container.style.top = y + 'px';
        container.style.right = 'auto';
        container.style.bottom = 'auto';
        panelPos.x = x;
        panelPos.y = y;
    }
    function stopDrag() {
        isDragging = false;
        document.removeEventListener('mousemove', onDrag);
        document.removeEventListener('mouseup', stopDrag);
    }

    // --- Controls ---
    function resetCamera() {
        if (!camera || !controls) return;
        camera.position.set(0, 15, 30);
        controls.target.set(0, 0, 0);
        controls.autoRotate = true;
    }

    function reLayout() {
        for (var i = 0; i < nodes.length; i++) {
            var spread = 15;
            nodes[i].pos.x = (Math.random() - 0.5) * spread;
            nodes[i].pos.y = (Math.random() - 0.5) * spread;
            nodes[i].pos.z = (Math.random() - 0.5) * spread;
            nodes[i].vel = { x: 0, y: 0, z: 0 };
        }
    }

    function toggleFullscreen() {
        isFullscreen = !isFullscreen;
        container.classList.toggle('fullscreen', isFullscreen);
        if (!isFullscreen && panelPos.x !== null) {
            container.style.left = panelPos.x + 'px';
            container.style.top = panelPos.y + 'px';
            container.style.right = 'auto';
            container.style.bottom = 'auto';
        } else if (!isFullscreen) {
            container.style.left = '';
            container.style.top = '';
            container.style.right = '20px';
            container.style.bottom = '20px';
        }
        onResize();
    }

    function clearGraph() {
        for (var i = 0; i < nodeMeshes.length; i++) {
            scene.remove(nodeMeshes[i]);
        }
        for (var j = 0; j < edgeLines.length; j++) {
            scene.remove(edgeLines[j]);
        }
        for (var k = 0; k < edgeParticles.length; k++) {
            scene.remove(edgeParticles[k].particle);
        }
        nodes = [];
        edges = [];
        nodeMap = {};
        nodeMeshes = [];
        edgeLines = [];
        edgeParticles = [];
    }

    function onResize() {
        if (!renderer || !camera) return;
        var wrap = container.querySelector('.attack-graph-canvas-wrap');
        if (!wrap) return;
        var w = wrap.clientWidth;
        var h = wrap.clientHeight;
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
        renderer.setSize(w, h);
    }

    function updateStats() {
        var el = container.querySelector('.attack-graph-stats');
        if (el) {
            el.textContent = nodes.length + ' nodes · ' + edges.length + ' edges';
        }
    }

    // --- SSE Event Parsing ---
    // Extracts hosts, services, and vulns from tool results
    var IP_REGEX = /\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b/g;
    var PORT_REGEX = /(\d{1,5})\/(?:tcp|udp)\s+(\w+)\s+(\w+)/gi;
    var DOMAIN_REGEX = /\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:com|net|org|io|dev|co|app|xyz|info|biz|gov|edu|mil|[a-z]{2}))\b/gi;

    function parseToolResult(toolName, result, target) {
        if (!result || typeof result !== 'string') return;
        if (!scene) return;

        // Extract IPs
        var ips = result.match(IP_REGEX) || [];
        var uniqueIps = {};
        ips.forEach(function (ip) {
            if (ip === '0.0.0.0' || ip === '255.255.255.255' || ip.startsWith('127.')) return;
            uniqueIps[ip] = true;
        });

        // Extract domains
        var domains = result.match(DOMAIN_REGEX) || [];
        var uniqueDomains = {};
        domains.forEach(function (d) {
            d = d.toLowerCase();
            if (d.length > 4) uniqueDomains[d] = true;
        });

        // Add target node
        var targetNode = null;
        if (target) {
            var targetType = target.match(/^\d/) ? 'host' : 'domain';
            targetNode = addNode(target, targetType, target);
        }

        // Add discovered IPs
        Object.keys(uniqueIps).forEach(function (ip) {
            var n = addNode(ip, 'host', ip);
            if (targetNode && ip !== target) {
                addEdge(target, ip, toolToEdgeType(toolName));
            }
        });

        // Add discovered domains
        Object.keys(uniqueDomains).forEach(function (d) {
            var n = addNode(d, 'domain', d);
            if (targetNode && d !== target) {
                addEdge(target, d, 'discovery');
            }
        });

        // Parse ports (nmap-style output)
        var portMatch;
        PORT_REGEX.lastIndex = 0;
        while ((portMatch = PORT_REGEX.exec(result)) !== null) {
            var port = portMatch[1];
            var state = portMatch[2];
            var service = portMatch[3];
            var hostForPort = target || Object.keys(uniqueIps)[0] || 'unknown';
            var serviceId = hostForPort + ':' + port;
            addNode(serviceId, 'service', port + '/' + service, state);
            addEdge(hostForPort, serviceId, 'contains');
        }

        // Detect vulnerabilities mentioned
        var vulnPatterns = [
            /CVE-\d{4}-\d{4,}/gi,
            /\b(critical|high)\s+(?:severity\s+)?(?:vulnerability|vuln|finding)/gi,
            /\bSQL\s*injection/gi,
            /\bXSS\b/gi,
            /\bRCE\b/gi,
            /\bSSRF\b/gi,
            /\bLFI\b/gi,
            /\bRFI\b/gi
        ];
        vulnPatterns.forEach(function (pat) {
            var matches = result.match(pat) || [];
            matches.forEach(function (m) {
                var vulnId = (target || 'unknown') + ':' + m.toUpperCase();
                addNode(vulnId, 'vulnerability', m, 'Found by ' + toolName);
                if (target) addEdge(target, vulnId, 'exploit');
            });
        });

        // Detect credentials
        if (/password|credential|hash|token|secret|api.?key/i.test(result)) {
            var credId = (target || 'unknown') + ':creds:' + toolName;
            addNode(credId, 'credential', 'Credentials', 'Found by ' + toolName);
            if (target) addEdge(target, credId, 'access');
        }
    }

    function toolToEdgeType(toolName) {
        if (!toolName) return 'discovery';
        var name = toolName.toLowerCase();
        if (/nmap|masscan|rustscan|scan/.test(name)) return 'scan';
        if (/sqlmap|xsser|exploit|metasploit/.test(name)) return 'exploit';
        if (/ssh|rdp|smb|netexec|lateral/.test(name)) return 'lateral';
        if (/hydra|john|hashcat|crack|brute/.test(name)) return 'access';
        return 'discovery';
    }

    function parseResponseText(text) {
        if (!text || typeof text !== 'string' || !scene) return;
        // Look for IPs and domains in AI response text
        var ips = text.match(IP_REGEX) || [];
        ips.forEach(function (ip) {
            if (ip === '0.0.0.0' || ip === '255.255.255.255' || ip.startsWith('127.')) return;
            addNode(ip, 'host', ip);
        });
    }

    // --- Public API ---
    function show() {
        createContainer();
        container.classList.add('visible');
        loadThreeJS(function () {
            initScene();
            onResize();
        });
    }

    function hide() {
        if (container) container.classList.remove('visible');
    }

    function toggle() {
        if (container && container.classList.contains('visible')) {
            hide();
        } else {
            show();
        }
    }

    function isVisible() {
        return container && container.classList.contains('visible');
    }

    window.attackGraph3D = {
        show: show,
        hide: hide,
        toggle: toggle,
        isVisible: isVisible,
        addNode: function (id, type, label, detail) {
            if (!scene) return;
            return addNode(id, type, label, detail);
        },
        addEdge: function (source, target, type) {
            if (!scene) return;
            return addEdge(source, target, type);
        },
        parseToolResult: parseToolResult,
        parseResponseText: parseResponseText,
        clearGraph: clearGraph,
        resetCamera: resetCamera,
        getNodeCount: function () { return nodes.length; },
        getEdgeCount: function () { return edges.length; }
    };

})();
