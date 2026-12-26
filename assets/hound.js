/*!
 * TowerHound mascot: a watchtower and a small black-and-tan hound that patrols
 * the dashboard cards, nose down. No dependencies, no network requests.
 *
 * It is decoration: it shows the state that the page already has (a running scan, a finding that needs a review) and
 * reads or sends nothing. Under "reduce motion" it stands still.
 */
(function (global) {
  'use strict';

  var NS = 'http://www.w3.org/2000/svg';
  var C = {
    coat: '#141f36', coatTop: '#2a3a5c', coatFar: '#0a101d', ear: '#22304e', earFar: '#0c1424',
    tan: '#eda836', tanFar: '#b87a1c', tanLight: '#ffd27a', nose: '#05080f',
    green: '#3ddc97', tongue: '#f0788a', red: '#e5484d', amber: '#f5b83d', navy: '#0b1220'
  };
  var DEFAULTS = {
    root: '#th-main', hero: '.th-hero', targets: '.th-col-4 > .th-stack', alertTarget: '.th-col-4 > .th-stack', // the first one: Findings
    state: 'idle', scale: 0.86, storageKey: 'towerhound-mascot-rest',
    labels: { rest: 'Call the hound in', wake: 'Send the hound out' },
    manual: false // tests: advance time yourself with step(seconds)
  };

  /* ---------- small maths ---------- */
  function clamp(v, a, b) { return v < a ? a : v > b ? b : v; }
  function lerp(a, b, t) { return a + (b - a) * t; }
  function ease(t) { return t * t * (3 - 2 * t); }
  function rand(a, b) { return a + Math.random() * (b - a); }
  function f(n) { return Math.round(n * 100) / 100; }

  // Outline around two circles of different size: every limb is made of these.
  function limb(ax, ay, ra, bx, by, rb) {
    var dx = bx - ax, dy = by - ay, d = Math.hypot(dx, dy);
    if (d <= Math.abs(ra - rb) + 0.01) {
      if (rb > ra) { ax = bx; ay = by; ra = rb; }
      return 'M' + f(ax - ra) + ' ' + f(ay) + 'a' + f(ra) + ' ' + f(ra) + ' 0 1 0 ' + f(2 * ra) + ' 0a' + f(ra) + ' ' + f(ra) + ' 0 1 0 ' + f(-2 * ra) + ' 0Z';
    }
    var g = Math.atan2(dy, dx), a = Math.acos((ra - rb) / d);
    function p(x, y, r, t) { return f(x + r * Math.cos(t)) + ' ' + f(y + r * Math.sin(t)); }
    return 'M' + p(ax, ay, ra, g + a) + 'L' + p(bx, by, rb, g + a) +
      'A' + f(rb) + ' ' + f(rb) + ' 0 ' + (a > Math.PI / 2 ? 1 : 0) + ' 0 ' + p(bx, by, rb, g - a) +
      'L' + p(ax, ay, ra, g - a) +
      'A' + f(ra) + ' ' + f(ra) + ' 0 ' + (a < Math.PI / 2 ? 1 : 0) + ' 0 ' + p(ax, ay, ra, g + a) + 'Z';
  }
  // Closed smooth curve through points.
  function blob(p) {
    var n = p.length, s = 'M' + f(p[0][0]) + ' ' + f(p[0][1]);
    for (var i = 0; i < n; i++) {
      var a = p[(i + n - 1) % n], b = p[i], c = p[(i + 1) % n], d = p[(i + 2) % n];
      s += 'C' + f(b[0] + (c[0] - a[0]) / 6) + ' ' + f(b[1] + (c[1] - a[1]) / 6) + ' ' +
        f(c[0] - (d[0] - b[0]) / 6) + ' ' + f(c[1] - (d[1] - b[1]) / 6) + ' ' + f(c[0]) + ' ' + f(c[1]);
    }
    return s + 'Z';
  }
  // Middle joint of a two-bone limb.
  function joint(ax, ay, bx, by, l1, l2, side) {
    var dx = bx - ax, dy = by - ay, d = clamp(Math.hypot(dx, dy), Math.abs(l1 - l2) + 0.1, l1 + l2 - 0.05);
    var t = Math.atan2(dy, dx) + side * Math.acos(clamp((l1 * l1 + d * d - l2 * l2) / (2 * l1 * d), -1, 1));
    return [ax + l1 * Math.cos(t), ay + l1 * Math.sin(t)];
  }
  function mix(a, b, t) { // two #rrggbb colours
    var x = parseInt(a.slice(1), 16), y = parseInt(b.slice(1), 16);
    return 'rgb(' + [16, 8, 0].map(function (k) { return Math.round(lerp(x >> k & 255, y >> k & 255, t)); }).join() + ')';
  }
  function hermite(a, va, b, vb, T, t) { // height a..b with given speeds at both ends
    var u = t / T, u2 = u * u, u3 = u2 * u;
    return (2 * u3 - 3 * u2 + 1) * a + (u3 - 2 * u2 + u) * T * va + (3 * u2 - 2 * u3) * b + (u3 - u2) * T * vb;
  }
  function through(a, m, b, t) { var c = 2 * m - (a + b) / 2; return (1 - t) * (1 - t) * a + 2 * t * (1 - t) * c + t * t * b; } // curve that passes m half way
  function el(name, attrs, parent) {
    var e = document.createElementNS(NS, name);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function div(cls, parent, tag) {
    var e = document.createElement(tag || 'div');
    e.className = cls; parent.appendChild(e); return e;
  }

  /* ---------- the hound ---------- */
  // Units: withers about 42 high, facing right, ground at y = 0.
  // hip/sho: body anchors; head: skull centre; hock/wrist: lower-leg offset above the paw.
  function pose(o) {
    var b = { hipX: -19, hipY: -30, shoX: 15, shoY: -30, headX: 33, headY: -46, pitch: 4, tail: 55, curl: 9, wag: 5, wagHz: 1.4,
      hindX: -21, foreX: 16, hockX: -5, hockY: -9, wristX: -0.5, wristY: -6, lift: 0, lids: 1, pant: 0, sniff: 0 };
    for (var k in o) b[k] = o[k];
    return b;
  }
  var POSES = {
    stand: pose({}),
    walk: pose({ headX: 35, headY: -43, pitch: 8, wag: 8, wagHz: 1.8 }),
    trot: pose({ headX: 37, headY: -44, pitch: 5, tail: 35, wag: 7, wagHz: 2.6, pant: 0.6 }),
    sniff: pose({ shoY: -26.5, headX: 34, headY: -11.5, pitch: 27, tail: 62, curl: 11, wag: 13, wagHz: 2.6, sniff: 1 }),
    sit: pose({ hipX: -12, hipY: -12.5, shoX: 11, shoY: -31, headX: 25, headY: -49, pitch: 2, tail: -12, curl: 7, wag: 9, wagHz: 1.8, hindX: -1, hockX: -10, hockY: -2, foreX: 14 }),
    happy: pose({ hipX: -12, hipY: -12.5, shoX: 11, shoY: -31, headX: 24, headY: -50, pitch: -12, tail: 8, curl: 9, wag: 26, wagHz: 5, hindX: -1, hockX: -10, hockY: -2, foreX: 14, pant: 1 }),
    lie: pose({ hipX: -18, hipY: -11, shoX: 13, shoY: -12, headX: 31, headY: -9.5, pitch: 5, tail: -22, curl: 5, wag: 1.5, wagHz: 0.4, hindX: -7, hockX: -10, hockY: -2, foreX: 27, wristX: -8, wristY: -1, lids: 0 }),
    point: pose({ hipX: -20, shoX: 17, shoY: -29, headX: 37, headY: -33, pitch: 20, tail: 6, curl: 0, wag: 0.6, wagHz: 7, hindX: -25, lift: 1 }),
    air: pose({ headX: 36, headY: -44, pitch: 2, tail: 22, curl: 5, wag: 3 })
  };

  function Dog(svg) {
    var uid = 'th' + Math.random().toString(36).slice(2, 7);
    var defs = el('defs', {}, svg);
    var g = el('linearGradient', { id: uid + 'c', x1: 0, y1: 0, x2: 0, y2: 1 }, defs);
    el('stop', { offset: 0, 'stop-color': C.coatTop }, g); el('stop', { offset: 0.65, 'stop-color': C.coat }, g);
    var s = el('radialGradient', { id: uid + 's' }, defs);
    el('stop', { offset: 0, 'stop-color': C.navy, 'stop-opacity': 0.28 }, s); el('stop', { offset: 1, 'stop-color': C.navy, 'stop-opacity': 0 }, s);

    this.svg = svg;
    this.shadow = el('ellipse', { cx: 0, cy: 0, rx: 40, ry: 4, fill: 'url(#' + uid + 's)' }, svg);
    var b = this.body = el('g', {}, svg), coat = this.coat = 'url(#' + uid + 'c)';
    function group() { return el('g', {}, b); }
    function path(fill, parent) { return el('path', { fill: fill }, parent); }
    var g1 = group(); this.tail = path(C.coat, g1); this.tailTip = path(C.tan, g1);
    this.legs = [[-1, 1, 0.5, 0.5], [-1, 0, 0.75, 1], [1, 1, 0, 0], [1, 0, 0.25, 0.5]].map(function (l) { // side, hind?, step offset at a walk, at a trot
      var g = group(); return { side: l[0], hind: l[1], walk: l[2], trot: l[3], g: g, low: path(C.tan, g), up: path(coat, g) };
    });
    var g2 = group(); this.core = path(C.coat, g2); this.torso = path(coat, g2);
    this.chest = path(C.tan, g2);
    var g3 = group(); this.neck = path(coat, g3);
    var g4 = group();
    this.bib = el('ellipse', { fill: C.tan }, g4);
    this.collar = el('path', { stroke: C.green, 'stroke-width': 3.2, 'stroke-linecap': 'round', fill: 'none' }, g4);
    this.tag = el('circle', { r: 2.1, fill: C.amber, stroke: '#fff', 'stroke-width': 0.6 }, g4);
    this.parts = [{ g: g1 }, { g: g2 }, { g: g3 }, { g: g4 }].concat(this.legs);

    // The head: round volumes that hold from every angle, and the drawn profile on top when seen from the side.
    var h = this.head = group(); this.parts.push({ g: h });
    var ear = 'M-3-1.5C1.5-3.5 5 .5 4.8 7 4.6 13.5 2.4 18.2-1.3 17.8-5.6 17.3-6.8 9.5-5.8 4-5.2 1.2-4.6-.6-3-1.5Z';
    this.earsBack = el('g', {}, h);
    this.tongue = el('path', { d: 'M-2.2 0C-2.6 3.5-2 6.8 0 6.8 2.1 6.8 2.4 3.6 2 0Z', fill: C.tongue }, h);
    this.skull = path(C.coat, h); this.muzzle = path(C.tan, h); this.bridge = path(C.coat, h);
    this.seam = el('path', { fill: 'none', stroke: '#8a5a12', 'stroke-width': 0.9, 'stroke-linecap': 'round' }, h);
    var side = this.side = el('g', {}, h);
    el('path', { d: 'M-7.4 1C-8.2-6-2.4-9.3 2.6-8.3 6-7.6 7.6-5.4 9.4-4.2 12-3.5 15-3.5 17.8-3 20.3-2.4 21-.4 20.6 1.6 20.2 4.2 18 5.8 14.4 6 10.4 6.4 7 8 2.6 8.3-3.4 8.7-6.9 6-7.4 1Z', fill: coat }, side);
    el('path', { d: 'M8.6-1.6C12-2.6 16.6-2.2 20.7.4 20.6 4 18 5.8 14.4 6 10.4 6.4 7.4 7.8 3.6 8.2.8 6.6 2.4 1 8.6-1.6Z', fill: C.tan }, side);
    el('path', { d: 'M19 3.2C16.4 4.2 12.6 3.2 9.6 4.6', fill: 'none', stroke: '#8a5a12', 'stroke-width': 0.9, 'stroke-linecap': 'round' }, side);
    this.nose = el('g', {}, h);
    el('ellipse', { cx: 0, cy: 0, rx: 2.7, ry: 2.2, fill: C.nose }, this.nose);
    el('ellipse', { cx: -0.2, cy: -1, rx: 0.9, ry: 0.5, fill: '#8fa3c7' }, this.nose);
    this.face = [1, -1].map(function (z) {
      var brow = el('ellipse', { rx: 1.7, ry: 1, fill: C.tan }, h), eye = el('g', {}, h);
      el('ellipse', { cx: 0, cy: 0, rx: 2, ry: 2.1, fill: '#fff4d9' }, eye);
      el('circle', { cx: 0.45, cy: 0.1, r: 1.55, fill: '#3b1f08' }, eye);
      el('circle', { cx: 1, cy: -0.6, r: 0.55, fill: '#fff' }, eye);
      var lid = el('path', { d: 'M-1.8-.2C-.8.7.8.7 1.8-.1', fill: 'none', stroke: C.tanLight, 'stroke-width': 0.9, 'stroke-linecap': 'round' }, h);
      return { z: z, brow: brow, eye: eye, lid: lid };
    });
    this.earsFront = el('g', {}, h);
    this.ears = [1, -1].map(function (z) { return { z: z, back: z < 0, e: el('path', { d: ear, stroke: C.navy, 'stroke-width': 0.7 }, z < 0 ? this.earsBack : this.earsFront) }; }, this);

    this.scent = [0, 1, 2, 3].map(function () { return el('circle', { r: 1.3, fill: '#1f9d68' }, b); });
    this.zz = [0, 1, 2].map(function () { return el('path', { d: 'M0 0h5l-5 6h5', fill: 'none', stroke: '#5f7a94', 'stroke-width': 1.5, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }, svg); });
    this.hit = el('rect', { 'class': 'th-m-hit', x: -34, y: -58, width: 88, height: 58, fill: 'transparent' }, svg);

    this.p = pose({}); this.phase = 0; this.gait = 0; this.run = 0; this.t = 0; this.wagT = 0;
    this.earA = 0; this.earV = 0; this.lastPitch = 0; this.blink = 2; this.noseX = 40; this.step = 0; this.jump = null;
    this.yaw = { head: [0, 0], sho: [0, 0], hip: [0, 0] }; this.order = '';
  }
  // Heading: 0 faces right, PI faces left, half way faces the viewer. The head leads a turn and the hips follow.
  Dog.prototype.heading = function (dt, dir, snap) {
    var goal = dir < 0 ? Math.PI : 0, y = this.yaw, w = { head: 13, sho: 10, hip: 8 };
    for (var k in w) {
      if (snap) { y[k] = [goal, 0]; continue; }
      for (var i = 0, h = dt / 4; i < 4; i++) { y[k][1] += (w[k] * w[k] * (goal - y[k][0]) - 2 * w[k] * y[k][1]) * h; y[k][0] += y[k][1] * h; }
      y[k][0] = clamp(y[k][0], 0, Math.PI);
    }
    var rate = Math.abs(y.hip[1]); this.step = clamp(rate / 4, 0, 1);
    if (!snap) this.phase = (this.phase + rate * dt * 0.3) % 1; // small steps on the spot
    return Math.abs(goal - y.hip[0]);
  };
  // target: pose name; moved: distance walked since the last frame, in hound units
  Dog.prototype.update = function (dt, target, moved, jump, snap) {
    var p = this.p, q = POSES[target], k = snap ? 1 : 1 - Math.exp(-dt * (target === 'lie' ? 4 : 8));
    for (var key in q) p[key] += (q[key] - p[key]) * k;
    this.t += dt; this.wagT += dt * p.wagHz * Math.PI * 2;
    var speed = dt > 0 ? moved / dt : 0;
    this.gait += ((speed > 4 ? 1 : 0) - this.gait) * (snap ? 1 : 1 - Math.exp(-dt * 10));
    this.run += ((speed > 85 ? 1 : 0) - this.run) * (1 - Math.exp(-dt * 6));
    var stride = lerp(clamp(9 + speed * 0.18, 12, 21), 28, this.run), duty = lerp(0.64, 0.5, this.run);
    this.phase = (this.phase + moved / (stride / duty)) % 1;
    this.stride = stride; this.duty = duty; this.jump = jump;
    // ears: a damped pendulum, kicked by steps and head turns
    var bob = Math.sin(this.phase * Math.PI * 4);
    var force = -this.earA * 90 - this.earV * 7 + (this.lastPitch - p.pitch) * 60 + bob * this.gait * 420 - (jump ? jump.vy * 6 : 0); // vy: falling speed, so ears fly up on the way down
    if (!snap) { this.earV += force * dt; this.earA = clamp(this.earA + this.earV * dt, -55, 45); }
    this.lastPitch = p.pitch;
    this.blink -= dt; if (this.blink < -0.13) this.blink = rand(1.6, 4.5);
    this.draw(bob);
  };
  Dog.prototype.paw = function (offset) {
    var u = (this.phase + offset) % 1, s = this.stride, d = this.duty, w = this.gait;
    if (u < d) return [lerp(s / 2, -s / 2, u / d) * w, 0];
    var v = (u - d) / (1 - d);
    return [lerp(-s / 2, s / 2, ease(v)) * w, -Math.sin(v * Math.PI) * Math.max(lerp(5, 8, this.run) * w, 4 * this.step)];
  };
  Dog.prototype.draw = function (bob) {
    var p = this.p, self = this, J = this.jump, breath = Math.sin(this.t * (p.pant > 0.5 ? 9 : 2.4)) * 0.45;
    var hx = p.hipX, hy = p.hipY + bob * 0.9 * this.gait, sx = p.shoX, sy = p.shoY - bob * 0.9 * this.gait;
    var Y = this.yaw, body = (Y.hip[0] + Y.sho[0]) / 2, cB = Math.cos(body), sB = Math.sin(body), tilt = 0;
    if (J) { tilt = J.tilt; var st = Math.sin(tilt * Math.PI / 180); sy += sx * st; hy += hx * st; }
    // Puts a point of the hound (x along the body, z across it) on the screen. DEPTH lowers what comes closer.
    var DEPTH = 0.14;
    function frame(ax, yaw, depth) {
      var c = Math.cos(yaw), s = Math.sin(yaw);
      return function (x, y, z) { z = z || 0; return [ax * cB + (x - ax) * c - z * s, y + (ax * sB + (x - ax) * s) * (depth || DEPTH)]; };
    }
    var hipF = frame(hx, Y.hip[0]), shoF = frame(sx, Y.sho[0]), midF = frame(0, body);
    function tube(F, a, ra, b, rb) { var A = F(a[0], a[1], a[2]), B = F(b[0], b[1], b[2]); return limb(A[0], A[1], ra, B[0], B[1], rb); }

    this.legs.forEach(function (l, i) {
      var hind = l.hind, F = hind ? hipF : shoF, c = Math.cos(hind ? Y.hip[0] : Y.sho[0]), far = (1 - l.side * c) / 2, near = far < 0.5;
      var w = self.paw(lerp(l.walk, l.trot, self.run)), px = (hind ? p.hindX : p.foreX) + w[0], py = w[1], z = l.side * 4.6, lift = -py, ext = 0, toe = 0;
      if (J) {
        var k = (hind ? J.hind : J.fore)[far < 0.5 ? 0 : 1];
        px = lerp(px, k.x, J.mix); py = lerp(py, k.y, J.mix); lift = lerp(lift, k.lift, J.mix); ext = k.ext || 0; toe = k.toe || 0;
      }
      px += (hind ? 2 : 2.5) * far;
      if (!hind && near && !J) { px += p.lift * 5; py -= p.lift * 11; lift += p.lift * 11; }
      var kx, ky, ox, oy, j, tr = toe * Math.PI / 180, tip = [px - 0.4 + 4.2 * Math.cos(tr), py - 2 + 4.2 * Math.sin(tr), z];
      if (hind) {
        var fold = clamp(lift / 8, 0, 1); kx = px + lerp(p.hockX, 5, ext) - fold * 3; ky = py + p.hockY + fold * 2;
        ox = hx + 2 * far; oy = hy + 2; j = joint(ox, oy, kx, ky, 12.5, 13, -1);
        l.up.setAttribute('d', tube(F, [ox, oy, z * 0.8], lerp(8.6, 7.5, far), [j[0], j[1], z], 4.9) + tube(F, [j[0], j[1], z], 4.9, [lerp(j[0], kx, 0.62), lerp(j[1], ky, 0.62), z], 3.2));
        l.low.setAttribute('d', tube(F, [j[0], j[1], z], 4, [kx, ky, z], 2.5) + tube(F, [kx, ky, z], 2.5, [px, py - 2.4, z], 2.2) + tube(F, [px - 0.4, py - 2.4, z], 2.4, tip, 2));
      } else {
        var bend = clamp(lift / 9, 0, 1); kx = px + p.wristX + bend * 3.4; ky = py + p.wristY + bend * 1.5;
        ox = sx + 2 * far; oy = sy + 6; j = joint(ox, oy, kx, ky, 11, 11, 1); if (!J) j[1] = Math.min(j[1], -4.2);
        l.up.setAttribute('d', tube(F, [ox, oy, z], lerp(6.6, 5.5, far), [j[0], j[1], z], 3.9) + tube(F, [j[0], j[1], z], 3.9, [lerp(j[0], kx, 0.35), lerp(j[1], ky, 0.35), z], 3.1));
        l.low.setAttribute('d', tube(F, [j[0], j[1], z], 3.3, [kx, ky, z], 2.5) + tube(F, [kx, ky, z], 2.5, [px, py - 2.4, z], 2.3) + tube(F, [px - 0.4, py - 2.4, z], 2.4, tip, 2));
      }
      var dark = clamp(far * 2 - 1, 0, 1);
      l.up.setAttribute('fill', dark ? mix(C.coat, C.coatFar, dark) : self.coat); l.low.setAttribute('fill', mix(C.tan, C.tanFar, dark));
      l.depth = (hind ? hx : sx) * sB + l.side * 4.6 * c + i * 0.01;
    });

    var mx = (hx + sx) / 2, my = (hy + sy) / 2;
    function flat(q) { return midF(q[0], q[1]); }
    this.torso.setAttribute('d', blob([[hx - 9, hy + 2], [hx - 6, hy - 6], [hx + 4, hy - 8.8], [mx, my - 8.6], [sx - 4, sy - 10.6], [sx + 6, sy - 8],
      [sx + 10.5, sy + 1], [sx + 6.5, sy + 10.5], [sx - 5, sy + 12.6 + breath], [mx, my + 9 + breath], [hx + 8, hy + 6.5], [hx - 2, hy + 9]].map(flat)));
    if (sB > 0.02) { // while turning, the ribcage and rump keep their own thickness
      var d3 = tube(midF, [hx + 2, hy], 7.8, [mx, my], 8) + tube(midF, [mx, my], 8, [sx + 0.5, sy + 1], 10.2) + tube(midF, [sx, sy + 1], 9.6, [sx, sy + 4], 8.2);
      this.core.setAttribute('d', d3);
    }
    this.core.style.display = sB > 0.02 ? '' : 'none';
    this.chest.setAttribute('d', blob([[sx + 7.5, sy - 3], [sx + 10.7, sy + 1.5], [sx + 6.7, sy + 10.4], [sx - 1, sy + 12.4 + breath], [sx + 3, sy + 6]].map(flat)));
    var sS = Math.sin(Y.sho[0]), q = shoF(sx + 8, sy + 3);
    var bib = this.bib, frontal = ease(clamp((sS - 0.45) / 0.45, 0, 1)); bib.setAttribute('cx', f(q[0])); bib.setAttribute('cy', f(q[1])); bib.setAttribute('rx', f(4.4 * frontal)); bib.setAttribute('ry', f(5.8 * frontal));

    // tail
    var x = hx - 7, y = hy - 4, tz = 0, d = '', r = 3;
    for (var i = 0; i < 6; i++) {
      var sway = Math.sin(this.wagT - i * 0.45) * p.wag * (0.4 + i * 0.22);
      var th = (180 + p.tail - tilt * 0.8 + p.curl * i + sway) * Math.PI / 180;
      var nx = x + 4.6 * Math.cos(th), ny = y + 4.6 * Math.sin(th), nz = tz + sway * 0.12, r2 = r - 0.33;
      if (i === 5) this.tailTip.setAttribute('d', tube(hipF, [x, y, tz], r, [nx, ny, nz], r2 - 0.1)); else d += tube(hipF, [x, y, tz], r, [nx, ny, nz], r2);
      x = nx; y = ny; tz = nz; r = r2;
    }
    this.tail.setAttribute('d', d);

    // neck, collar, head
    var sn = p.sniff, puff = Math.max(0, Math.sin(this.t * 26)) * sn * (Math.sin(this.t * 2.2) > -0.35 ? 1 : 0);
    var headX = p.headX + (sx - p.shoX) + Math.sin(this.t * 1.7) * 2.2 * sn, headY = p.headY - bob * 0.8 * this.gait * (1 - sn) - puff * 0.9 + breath * 0.3;
    var pitch = p.pitch + Math.sin(this.t * 1.7 + 1) * 4 * sn + tilt * 0.45;
    if (J) headY += headX * Math.sin(tilt * Math.PI / 180) * 0.8;
    var neckF = frame(sx, (Y.sho[0] + Y.head[0]) / 2), n0 = shoF(sx + 3, sy - 3), n1 = neckF(headX - 2.5, headY + 1.5), H = neckF(headX, headY);
    this.neck.setAttribute('d', limb(n0[0], n0[1], 8.4, n1[0], n1[1], 6));
    var cH = Math.cos(Y.head[0]), sH = Math.sin(Y.head[0]), sg = cH < 0 ? -1 : 1, aC = Math.abs(cH);
    var na = Math.atan2(n1[1] - n0[1], n1[0] - n0[0]), cx = lerp(n0[0], n1[0], 0.52), cy = lerp(n0[1], n1[1], 0.52);
    var ox = -Math.sin(na) * 6.7 * sg, oy = Math.cos(na) * 6.7 * sg;
    var bow = lerp(-2.4, -4, sH);
    this.collar.setAttribute('d', 'M' + f(cx - ox) + ' ' + f(cy - oy) + 'Q' + f(cx + Math.cos(na) * bow) + ' ' + f(cy + Math.sin(na) * bow) + ' ' + f(cx + ox) + ' ' + f(cy + oy));
    this.tag.setAttribute('cx', f(cx + ox * 1.1 * aC)); this.tag.setAttribute('cy', f(cy + oy * 1.1 * aC + 2 + 3 * sH));

    var pr = pitch * Math.PI / 180, cp = Math.cos(pr), sp = Math.sin(pr);
    function on(x, y, z) { var a = x * cp - y * sp, b = x * sp + y * cp; return [H[0] + a * cH - (z || 0) * sH, H[1] + b + a * sH * 0.3]; }
    function move(e, q, more) { e.setAttribute('transform', 'translate(' + f(q[0]) + ' ' + f(q[1]) + ')' + (more || '')); }
    var turned = clamp((1 - aC) / 0.02, 0, 1) > 0, show = turned ? '' : 'none', a, b;
    [this.skull, this.muzzle, this.bridge, this.seam].forEach(function (e) { e.style.display = show; });
    if (turned) {
      a = on(0, 0.3); this.skull.setAttribute('d', limb(a[0], a[1], 7.6 + sH * 0.6, a[0], a[1] + 0.02, 7.6 + sH * 0.6));
      a = on(7, 2); b = on(16.6, 1.6); this.muzzle.setAttribute('d', limb(a[0], a[1], 4.6 + sH * 0.7, b[0], b[1], 3.4 + sH * 0.8));
      a = on(4, -4); b = on(15, -2.2); this.bridge.setAttribute('d', limb(a[0], a[1], 2.8, b[0], b[1], 1.5));
      a = on(20, 0); this.seam.setAttribute('d', 'M' + f(a[0]) + ' ' + f(a[1]) + 'v' + f(3.4 * sH)); this.seam.setAttribute('opacity', f(sH));
    }
    this.side.setAttribute('transform', 'translate(' + f(H[0]) + ' ' + f(H[1]) + ') scale(' + f(cH || 0.01) + ' 1) rotate(' + f(pitch) + ')');
    this.side.setAttribute('opacity', aC > 0.93 ? 1 : 0);

    var spin = pitch * sg * aC, hang = -pitch * 0.9 + this.earA + (p.lids < 0.5 ? -38 : 0);
    this.ears.forEach(function (o) {
      var near = (1 + o.z * cH) / 2, q = on(lerp(1.6, -2.2, near), lerp(-5, -4.6, near), o.z * 8.6);
      var rot = lerp(hang * 0.8 - 14, hang, near) + pitch;
      move(o.e, q, ' rotate(' + f(rot * sg * aC + o.z * 9 * sH) + ') scale(' + f(sg * lerp(0.9, 1, near) * lerp(1, 0.6, sH)) + ' ' + f(lerp(0.9, 1, near)) + ')');
      o.e.setAttribute('fill', mix(C.earFar, C.ear, clamp(near * 2, 0, 1))); o.e.setAttribute('stroke-opacity', f(0.55 * clamp(near * 2, 0, 1)));
      var back = o.z * cH < -0.25;
      if (back !== o.back) { o.back = back; (back ? self.earsBack : self.earsFront).appendChild(o.e); }
    });
    var open = clamp(p.lids, 0, 1) * (this.blink < 0 ? 0.08 : 1), shut = open < 0.15;
    this.face.forEach(function (o) {
      var w = clamp((5.2 * sH + o.z * 4.2 * cH) / 3.4, 0, 1), vis = w > 0.3;
      o.brow.style.display = vis ? '' : 'none'; o.eye.style.display = vis && !shut ? '' : 'none'; o.lid.style.display = vis && shut ? '' : 'none';
      if (!vis) return;
      move(o.brow, on(6.1, -6, o.z * 3.6), ' rotate(' + f(spin + 18 * sg * aC - o.z * 12 * sH) + ') scale(' + f(w) + ' 1)');
      move(o.eye, on(5.2, -2.2, o.z * 4.3), ' rotate(' + f(spin) + ') scale(' + f(w * sg) + ' ' + f(Math.max(open, 0.01)) + ')');
      move(o.lid, on(5.2, -1.9, o.z * 4.3), ' rotate(' + f(spin) + ') scale(' + f(w) + ' 1)');
    });
    move(this.nose, on(19.6 + puff * 0.7, -1.7 - puff * 0.7), ' rotate(' + f(spin) + ') scale(' + sg + ' 1)');
    move(this.tongue, on(13.2, 5 - 7 + 6.2 * p.pant + Math.sin(this.t * 14) * 0.7 * p.pant), ' rotate(' + f(spin) + ')');
    this.tongue.style.display = p.pant > 0.1 ? '' : 'none';

    // scent specks drawn up into the nose
    var nose = on(20, -2);
    this.noseX = nose[0];
    this.scent.forEach(function (c, i) {
      var u = (self.t * 1.5 + i / 4) % 1;
      c.setAttribute('cx', f(nose[0] + sg * lerp(7 + (i % 3) * 5, 2, ease(u)))); c.setAttribute('cy', f(lerp(-0.5, nose[1] + 0.5, u * u) - Math.sin(u * Math.PI) * (3 + (i % 2) * 3)));
      c.setAttribute('opacity', f(Math.sin(u * Math.PI) * 0.85 * sn * aC));
    });

    // paint from back to front
    var P = this.parts; P[0].depth = -5 - 27 * sB; P[1].depth = 0; P[2].depth = 2 + 20 * sB; P[3].depth = 99; P[8].depth = 100;
    var sorted = P.slice().sort(function (m, n) { return m.depth - n.depth; }), key = sorted.map(function (o) { return P.indexOf(o); }).join();
    if (key !== this.order) { this.order = key; var first = this.scent[0]; sorted.forEach(function (o) { self.body.insertBefore(o.g, first); }); }
  };
  Dog.prototype.place = function (x, y, turn, scale, height, asleep) {
    this.svg.style.transform = 'translate3d(' + f(x) + 'px,' + f(y) + 'px,0)';
    this.body.setAttribute('transform', 'translate(0 ' + f(-height) + ') scale(' + f(scale) + ')');
    this.shadow.setAttribute('rx', f(36 * scale * (0.6 + 0.4 * Math.abs(turn)) * (1 - clamp(height / 70, 0, 0.5))));
    this.shadow.setAttribute('opacity', f(1 - clamp(height / 40, 0, 0.7)));
    this.hit.setAttribute('transform', 'scale(' + f((turn < 0 ? -1 : 1) * scale) + ' ' + f(scale) + ')');
    var self = this, dir = turn < 0 ? -1 : 1;
    this.zz.forEach(function (z, i) {
      var u = (self.t * 0.28 + i / 3) % 1;
      z.setAttribute('transform', 'translate(' + f((dir * 40 + Math.sin(u * 6) * 3 + u * 8) * scale) + ' ' + f((-24 - u * 24) * scale) + ') scale(' + f(0.45 + u * 0.55) + ')');
      z.setAttribute('opacity', asleep ? f(Math.sin(u * Math.PI) * 0.9) : 0);
    });
  };

  /* ---------- the tower ---------- */
  // Box 200 x 232, base line at y = 212, doorway x 81..119.
  var DOOR_L = 81, DOOR_R = 119, BASE = 212, LAMP_Y = 60;
  function Tower(stage) {
    var id = 'tw' + Math.random().toString(36).slice(2, 7), rail = '', leds = '';
    for (var x = 66; x <= 134; x += 8.5) rail += 'M' + x + ' 70V85';
    [[98, 18], [138, 14]].forEach(function (b, i) {
      for (var j = 0; j < 2; j++) leds += '<rect x="86" y="' + (b[0] + 4 + j * 6) + '" width="17" height="2" rx="1" fill="#3a4c70"/><circle class="led" cx="' + (109 + j * 0) + '" cy="' + (b[0] + 5 + j * 6) + '" r="1.5" fill="' + C.green + '"/>';
    });
    var svg = this.svg = el('svg', { 'class': 'th-m-tower', viewBox: '0 0 200 232', 'aria-hidden': 'true', focusable: 'false' }, stage);
    svg.innerHTML =
      '<defs>' +
      '<linearGradient id="' + id + 'w"><stop offset="0" stop-color="#fff"/><stop offset=".5" stop-color="#f6f9fb"/><stop offset="1" stop-color="#c3d2dc"/></linearGradient>' +
      '<linearGradient id="' + id + 'n"><stop offset="0" stop-color="#2a3a5c"/><stop offset=".45" stop-color="#141f36"/><stop offset="1" stop-color="#0b1220"/></linearGradient>' +
      '<linearGradient id="' + id + 'd" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#e09a22"/><stop offset="1" stop-color="#ffe3a3"/></linearGradient>' +
      '<radialGradient id="' + id + 'g"><stop class="lampc" offset="0" stop-color="#ffd673" stop-opacity=".95"/><stop class="lampc" offset="1" stop-color="#ffd673" stop-opacity="0"/></radialGradient>' +
      '<radialGradient id="' + id + 'b" gradientUnits="userSpaceOnUse" cx="100" cy="' + LAMP_Y + '" r="330"><stop class="lampc" offset="0" stop-color="#ffd673" stop-opacity=".85"/><stop class="lampc" offset=".45" stop-color="#ffd673" stop-opacity=".28"/><stop class="lampc" offset="1" stop-color="#ffd673" stop-opacity="0"/></radialGradient>' +
      '<clipPath id="' + id + 's"><path d="M64 212L77 88H123L136 212Z"/></clipPath></defs>' +
      '<path class="beam" fill="url(#' + id + 'b)"/><path class="beam" fill="url(#' + id + 'b)"/>' +
      '<path d="M-110 236C-80 236-72 213-36 213H196C226 213 236 236 270 236Z" fill="#c4e9d9"/>' +
      '<path d="M-110 236C-60 236-40 221 0 222 60 224 150 222 196 224 230 226 240 236 270 236Z" fill="#a9dcc6"/>' +
      '<path d="M138 213c1-9 8-13 14-10 3-7 15-7 17 1 7-2 12 3 12 9Z" fill="#5fbf98"/><path d="M160 213c0-6 5-9 10-7 3-4 11-3 12 7Z" fill="#48a983"/>' +
      '<g clip-path="url(#' + id + 's)"><rect x="60" y="84" width="80" height="130" fill="url(#' + id + 'w)"/>' +
      '<path d="M60 97h80v19H60zM60 135h80v19H60z" fill="url(#' + id + 'n)"/></g>' + leds +
      '<rect x="95" y="119" width="10" height="13" rx="5" fill="' + C.amber + '"/><path d="M100 119v13" stroke="#8a5a12" stroke-width="1"/>' +
      '<path d="M77 212V178a23 23 0 0 1 46 0V212Z" fill="' + C.navy + '"/>' +
      '<path d="M81 212V178a19 19 0 0 1 38 0V212Z" fill="url(#' + id + 'd)"/>' +
      '<path d="M58 211h84a3 3 0 0 1 3 3v2H55v-2a3 3 0 0 1 3-3Z" fill="#8fa7b8"/>' +
      '<path d="M76 97L66 90H134L124 97Z" fill="#0b1220"/><rect x="61" y="85" width="78" height="6" rx="2" fill="url(#' + id + 'n)"/>' +
      '<rect x="83" y="47" width="34" height="38" fill="#fff3cf"/><circle class="halo" cx="100" cy="' + LAMP_Y + '" r="34" fill="url(#' + id + 'g)"/>' +
      '<circle class="bulb" cx="100" cy="' + LAMP_Y + '" r="7" fill="#fff"/>' +
      '<path d="M84 47V85M94.500 47V85M105.500 47V85M116 47V85" stroke="#141f36" stroke-width="2"/>' +
      '<path d="M65 70H135" stroke="#0b1220" stroke-width="2" stroke-linecap="round"/><path d="' + rail + '" stroke="#0b1220" stroke-width="1.200"/>' +
      '<path d="M77 48C80 33 90 26 100 25 110 26 120 33 123 48Z" fill="url(#' + id + 'n)"/><rect x="75" y="45.500" width="50" height="4.500" rx="2.200" fill="' + C.amber + '"/>' +
      '<path d="M100 26V13" stroke="#0b1220" stroke-width="2"/><circle cx="100" cy="13" r="3" fill="' + C.amber + '"/>';
    this.beams = svg.querySelectorAll('.beam'); this.fade = svg.querySelector('#' + id + 'b'); this.halo = svg.querySelector('.halo');
    this.lamp = svg.querySelectorAll('.lampc'); this.leds = svg.querySelectorAll('.led');
    this.a = 0.5; this.speed = 0.5; this.mode = '';
  }
  Tower.prototype.update = function (dt, mode) {
    var self = this;
    if (mode !== this.mode) {
      this.mode = mode;
      var c = mode === 'alert' ? '#ff6b63' : '#ffd673';
      this.lamp.forEach(function (s) { s.setAttribute('stop-color', c); });
      this.leds.forEach(function (s, i) { s.setAttribute('fill', mode === 'alert' && i % 2 ? C.red : C.green); });
    }
    this.speed += ({ scanning: 1.9, alert: 1.5, rest: 0.25 }[mode] || 0.5) * dt - this.speed * dt;
    this.a += this.speed * dt;
    // The light turns about a vertical axis: seen from the side it stretches, shrinks and flares.
    this.fade.setAttribute('r', f(Math.max(30, 330 * Math.abs(Math.cos(this.a))))); // the light always fades out before its end
    this.beams.forEach(function (b, i) {
      var c = Math.cos(self.a + i * Math.PI), s = Math.sin(self.a + i * Math.PI), len = 330 * c, w = 8 + 34 * Math.abs(c);
      b.setAttribute('d', 'M100 ' + (LAMP_Y - 4) + 'L' + f(100 + len) + ' ' + f(LAMP_Y - w) + 'L' + f(100 + len) + ' ' + f(LAMP_Y + w) + 'L100 ' + (LAMP_Y + 4) + 'Z');
      b.setAttribute('opacity', f(Math.pow(Math.abs(c), 0.5) * (s > 0 ? 0.95 : 0.55)));
    });
    this.halo.setAttribute('r', f(24 + 16 * Math.pow(Math.abs(Math.sin(this.a)), 6)));
    this.leds.forEach(function (s, i) { s.setAttribute('opacity', Math.sin(self.a * 5 + i * 1.9) > -0.5 ? 1 : 0.25); });
  };

  /* ---------- the world: surfaces, moves, behaviour ---------- */
  function Mascot(options) {
    var o = this.o = Object.assign({}, DEFAULTS, options || {});
    o.labels = Object.assign({}, DEFAULTS.labels, (options || {}).labels);
    function find(v, base) { return typeof v === 'string' ? (base || document).querySelector(v) : v; }
    this.root = find(o.root); this.hero = find(o.hero, this.root);
    this.cards = typeof o.targets === 'string' ? Array.from(this.root.querySelectorAll(o.targets)) : Array.from(o.targets || []);
    this.alertCard = find(o.alertTarget, this.root);

    this.root.classList.add('th-m-root'); this.hero.classList.add('th-m-hero');
    this.stage = div('th-m-stage', this.hero); this.tower = new Tower(this.stage);
    var btn = this.btn = div('th-m-tower-btn', this.stage, 'button'); btn.type = 'button';
    this.layer = div('th-m-layer', this.root);
    this.scans = this.cards.map(function (c) {
      var s = div('th-m-scan', this.layer); s.setAttribute('aria-hidden', 'true');
      s.glow = div('glow', s, 'i'); s.dots = div('dots', s, 'i'); s.line = div('line', s, 'i'); return s;
    }, this);
    this.dogSvg = el('svg', { 'class': 'th-m-dog', 'aria-hidden': 'true', focusable: 'false' }, this.layer);
    this.dog = new Dog(this.dogSvg);

    this.hill = { hill: true }; this.pos = { s: this.hill, x: 0, h: 0, y: null }; this.dir = -1; this.turning = 0; this.dog.heading(0, -1, true);
    this.v = 0; this.pose = 'walk'; this.leaping = null; this.inside = true; this.sniffing = null; this.petT = 0;
    var saved = null; try { saved = localStorage.getItem(o.storageKey); } catch (e) { /* storage blocked */ }
    this.wish = o.state; this.state = saved === '1' ? 'rest' : o.state;
    this.motion = global.matchMedia('(prefers-reduced-motion: reduce)');
    this.measure(); this.pos.x = this.doorX; this.brain = this.think();
    this.label();

    var self = this;
    btn.addEventListener('click', function () {
      var rest = self.state !== 'rest';
      try { localStorage.setItem(o.storageKey, rest ? '1' : '0'); } catch (e) { /* storage blocked */ }
      self.apply(rest ? 'rest' : self.wish);
    });
    // The hound never takes a click away from the page: what is under it keeps working, and only a click on nothing else pets it.
    this.onPet = function (e) {
      var r = self.dog.hit.getBoundingClientRect();
      if (self.dogSvg.style.display === 'none' || e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) return;
      if (e.target.closest('a, button, input, select, textarea, label, summary')) return;
      self.petT = 2.4; if (self.motion.matches) self.still();
    };
    this.root.addEventListener('click', this.onPet);
    this.ro = new ResizeObserver(function () { self.measure(); if (self.motion.matches) self.still(); });
    [this.root, this.hero].concat(this.cards).forEach(function (e) { self.ro.observe(e); });
    this.seen = true;
    this.io = new IntersectionObserver(function (es) { self.seen = es[es.length - 1].isIntersecting; self.play(); });
    this.io.observe(this.root);
    this.onVis = function () { self.play(); };
    document.addEventListener('visibilitychange', this.onVis);
    this.motion.addEventListener('change', this.onVis);
    this.play();
  }
  var P = Mascot.prototype;

  P.setState = function (s) {
    if (!/^(idle|scanning|alert|rest)$/.test(s)) throw new Error('TowerHoundMascot: unknown state ' + s);
    if (s !== 'rest') this.wish = s;
    if (this.state === 'rest' && s !== 'rest' && this.saved()) return; // the person called the hound in: respect it
    this.apply(s);
  };
  P.saved = function () { try { return localStorage.getItem(this.o.storageKey) === '1'; } catch (e) { return false; } };
  P.apply = function (s) {
    if (s === this.state) return;
    this.state = s; this.restart = true; this.label();
    if (this.motion.matches) this.still();
  };
  P.label = function () {
    var t = this.state === 'rest' ? this.o.labels.wake : this.o.labels.rest;
    this.btn.setAttribute('aria-label', t); this.btn.title = t;
  };
  P.destroy = function () {
    cancelAnimationFrame(this.raf); this.raf = 0; this.dead = true; this.ro.disconnect(); this.io.disconnect();
    document.removeEventListener('visibilitychange', this.onVis); this.motion.removeEventListener('change', this.onVis);
    this.root.removeEventListener('click', this.onPet);
    this.stage.remove(); this.layer.remove(); this.root.classList.remove('th-m-root'); this.hero.classList.remove('th-m-hero', 'th-m-side', 'th-m-below', 'th-m-floor');
  };

  P.measure = function () {
    var hw = this.hero.offsetWidth, side = hw >= 600;
    this.hero.classList.toggle('th-m-side', side); this.hero.classList.toggle('th-m-below', !side);
    var R = this.root.getBoundingClientRect(), bl = this.root.clientLeft, bt = this.root.clientTop;
    function box(e) { var r = e.getBoundingClientRect(); return { x: r.left - R.left - bl, y: r.top - R.top - bt, w: r.width, h: r.height }; }
    var h = box(this.hero), k = side ? clamp((h.h - 6) / 232, 0.7, 0.98) : 0.78;
    this.scale = side ? this.o.scale : this.o.scale * 0.85;
    var tw = 200 * k, th = 232 * k, left = h.w - tw - (side ? 22 : -14);
    var svg = this.tower.svg.style; svg.width = tw + 'px'; svg.height = th + 'px'; svg.left = left + 'px';
    var b = this.btn.style; b.left = left + 58 * k + 'px'; b.width = 84 * k + 'px'; b.height = 204 * k + 'px'; b.bottom = 18 * k + 'px';
    var bl2 = this.hero.clientLeft, floor = h.y + h.h - this.hero.clientTop;
    this.doorX = h.x + bl2 + left + 100 * k; this.doorR = h.x + bl2 + left + DOOR_R * k;
    this.hill.y = floor - (232 - BASE) * k; this.hill.x0 = h.x + bl2 + left - 40 * k; this.hill.x1 = this.doorX;
    this.rootW = R.width;

    // Cards the hound can walk along: one row under the hero. Otherwise it stays on the hero's own floor.
    var boxes = this.cards.map(box), row = side && boxes.length > 0 && boxes.every(function (c) { return Math.abs(c.y - boxes[0].y) < 6 && c.y > h.y + h.h - 4; });
    this.hero.classList.toggle('th-m-floor', side && !row); // changes the height of the hero, so this runs again
    this.row = this.row || [];
    var next = row ? boxes.map(function (c, i) { return { x0: c.x, x1: c.x + c.w, y: c.y + 1, i: i }; }).sort(function (a, b) { return a.x0 - b.x0; })
      : [{ x0: h.x + 8, x1: h.x + h.w - 8, y: floor - 1, i: -1 }];
    var same = next.length === this.row.length && next.every(function (n, i) { return n.i === this.row[i].i; }, this);
    if (same) next.forEach(function (n, i) { Object.assign(this.row[i], n); }, this);
    else {
      this.row = next;
      if (!this.pos.s.hill) { this.pos = { s: this.hill, x: this.hill.x0 + 40, h: 0 }; this.restart = true; this.leaping = null; this.airborne = false; }
    }
    this.scans.forEach(function (s, i) {
      var c = boxes[i], st = s.style; st.left = c.x + 'px'; st.top = c.y + 'px'; st.width = c.w + 'px'; st.height = c.h + 'px';
      st.borderRadius = getComputedStyle(this.cards[i]).borderRadius;
    }, this);
    if (this.pos.s) this.pos.x = clamp(this.pos.x, this.pos.s.x0, this.pos.s.x1);
  };

  /* moves: generators that yield once per frame and receive dt */
  P.wait = function* (sec, name) { this.pose = name; this.v = 0; while (sec > 0) sec -= yield; };
  P.face = function* (dir) {
    if (this.dir === dir) return;
    this.dir = dir; this.v = 0; this.turning = Math.PI;
    this.pose = 'stand';
    while (this.turning > 0.3) yield;
  };
  P.walk = function* (x, gait, carry) { // carry: keep the speed up, a jump follows
    var top = { sniff: 30, hunt: 78, walk: 46, trot: 112 }[gait] * (this.scale / 0.86);
    x = clamp(x, this.pos.s.x0, this.pos.s.x1);
    if (Math.abs(x - this.pos.x) < 2) return;
    yield* this.face(x > this.pos.x ? 1 : -1);
    this.pose = gait === 'hunt' ? 'sniff' : gait;
    for (;;) {
      var dt = yield, left = Math.abs(x - this.pos.x);
      if (left < 1 || (x - this.pos.x) * this.dir < 0) break;
      this.v += (Math.min(top, carry ? top : 14 + left * 3) - this.v) * (1 - Math.exp(-dt * 6));
      this.pos.x += this.dir * Math.min(this.v * dt, left);
    }
  };
  // A leap has five parts: gather (hind feet step under, body sinks), push (hind feet still planted), free flight under
  // constant gravity, landing on the forefeet, and the hind feet arriving while the body settles.
  var GATHER = 0.17, PUSH = 0.12, LAND = 0.12, SETTLE = 0.15, GRAVITY = 640;
  P.plan = function (to, xT, xL) {
    var u = this.scale, r = 3 * u, rise = this.pos.s.y - to.y, top = Math.max(0, rise) + (Math.abs(rise) < 6 ? 12 : rise > 0 ? 9 : 8) * u;
    var vUp = Math.sqrt(2 * GRAVITY * (top - r)), vDown = Math.sqrt(2 * GRAVITY * (top - rise - r)), T = (vUp + vDown) / GRAVITY;
    var speed = Math.abs(xL - xT) / T;
    return { T: T, vUp: vUp, vDown: vDown, rise: rise, r: r, speed: speed, before: speed * (0.45 * GATHER + 0.8 * PUSH), after: speed * (0.9 * LAND + 0.625 * SETTLE) };
  };
  P.leap = function* (to, xT, xL, gait) {
    var dir = xL > this.pos.x ? 1 : -1, p = this.plan(to, xT, xL), x0 = xT - dir * p.before;
    if ((x0 - this.pos.x) * dir > 2) yield* this.walk(x0, gait, true);
    yield* this.face(dir);
    x0 = this.pos.x;
    var u = this.scale, v0 = this.v, tg = GATHER, tp = tg + PUSH, td = tp + p.T, te = td + LAND, tf = te + SETTLE;
    // speed so that the landing spot is met from wherever the run-up ended
    var V = (Math.abs(xL - x0) - v0 * tg / 2) / (0.3 * tg + 0.8 * PUSH + p.T);
    var knots = [[0, v0], [tg, 0.6 * V], [tp, V], [td, V], [te, 0.8 * V], [tf, 0.45 * V]];
    function gone(t) { // distance covered
      for (var i = 1, sum = 0; i < knots.length; i++) {
        var a = knots[i - 1], b = knots[i], w = b[0] - a[0], k = clamp((t - a[0]) / w, 0, 1);
        sum += w * (a[1] * k + (b[1] - a[1]) * k * k / 2);
      }
      return sum;
    }
    var sink = -5.5 * u, deep = -(4 + Math.min(3, p.vDown / 80)) * u, y0 = this.pos.s.y, end = gone(tf);
    function height(t) { // of the body, above the first surface
      if (t < tg) return sink * ease(t / tg);
      if (t < tp) return hermite(sink, 0, p.r, p.vUp, PUSH, t - tg);
      if (t < td) return p.r + p.vUp * (t - tp) - GRAVITY * (t - tp) * (t - tp) / 2;
      if (t < te) return p.rise + hermite(p.r, -p.vDown, deep, 0, LAND, t - td);
      return p.rise + deep * (1 - ease(clamp((t - te) / SETTLE, 0, 1)));
    }
    function lean(vy) { return clamp(-Math.atan2(vy, V) * 57.3 * 0.6, -26, 24); }
    function at(world, t) { return (world - gone(t)) / u; } // a planted foot, seen from the body
    function fore(t, late) {
      var s = clamp(t - late, 0, tf), h = height(t), k, a;
      if (s < tg) return { x: at(16 * u, t), y: h / u, lift: 0 };
      if (s < td) {
        k = (s - tg) / (td - tg); a = Math.sin(Math.PI * k);
        return { x: through(at(16 * u, tg), 26, 28, k), y: through(height(tg) / u, -13, height(td) / u - p.rise / u, k), lift: 9 * a, toe: 70 * a };
      }
      var plant = gone(td) + 28 * u;
      if (s < te) return { x: at(plant, t), y: (h - p.rise) / u, lift: 0 };
      k = (s - te) / SETTLE; a = Math.sin(Math.PI * k) * 4;
      return { x: lerp(at(plant, te), 16, ease(clamp(k + late / SETTLE * k, 0, 1))), y: (h - p.rise) / u - a, lift: a };
    }
    function hind(t, late) {
      var s = clamp(t - late, 0, tf), h = height(t), k, a, spot = gone(tg) - 14 * u;
      if (s < tg) { k = s / tg; a = Math.sin(Math.PI * k) * 4; return { x: lerp(-21, -14, ease(k)), y: h / u - a, lift: a }; }
      if (t < tp) { k = (t - tg) / PUSH; return { x: at(spot, t), y: h / u, lift: 0, ext: k, toe: 55 * k }; }
      var arrive = end - 21 * u;
      if (s < te) {
        k = clamp((t - tp) / (te - tp + late), 0, 1); a = 1 - k;
        return { x: through(at(spot, tp), -27, at(arrive, te), k), y: through(p.r / u, -10, deep / u, k), lift: 8 * Math.sin(Math.PI * k), ext: a * a, toe: 85 * Math.sin(Math.PI * (0.22 + 0.78 * k)) };
      }
      return { x: at(arrive, t), y: (h - p.rise) / u, lift: 0 };
    }
    this.pose = 'air'; this.airborne = true;
    var t = 0;
    while (t < tf) {
      t = Math.min(t + (yield), tf);
      var h = height(t), vy = t > tp && t < td ? p.vUp - GRAVITY * (t - tp) : 0, tilt;
      if (t < tg) tilt = 5 * ease(t / tg);
      else if (t < tp) tilt = lerp(5, lean(p.vUp), ease((t - tg) / PUSH));
      else if (t < td) tilt = lean(vy);
      else tilt = lean(-p.vDown) * (1 - ease((t - td) / (tf - td)));
      this.pos.x = x0 + dir * gone(t);
      this.pos.y = y0 - h; // body
      this.pos.h = lerp(y0, to.y, ease(clamp((t - tp) / p.T, 0, 1))) - this.pos.y; // above the shadow
      if (t > te) this.pose = 'walk';
      this.leaping = { mix: ease(clamp(t / 0.1, 0, 1)), tilt: tilt, vy: -vy, fore: [fore(t, 0), fore(t, 0.03)], hind: [hind(t, 0.02), hind(t, 0)] };
    }
    this.pos = { s: to, x: this.pos.x, h: 0, y: null }; this.v = 0.45 * V; this.leaping = null; this.airborne = false;
  };
  P.below = function () { // the card just under the hill's edge
    var x = this.hill.x0 - 26, r = this.row; for (var i = 0; i < r.length; i++) if (x <= r[i].x1) return i; return r.length - 1;
  };
  P.go = function* (target, x, gait) {
    var r = this.row, u = this.scale;
    while (this.pos.s !== target) {
      var at = r.indexOf(this.pos.s), want = r.indexOf(target), b = this.below(), hop = gait === 'sniff' || gait === 'hunt' ? 'walk' : gait, H = this.hill.x0;
      var spot = function (x) { return clamp(x, r[b].x0 + 44 * u, r[b].x1 - 30 * u); };
      if (at < 0) yield* this.leap(r[b], H + 12 * u, spot(H - 62 * u), hop);
      else if (want < 0 && at === b) {
        var from = spot(H - 60 * u);
        if (this.pos.x > from - 30 * u) yield* this.walk(from - 34 * u, hop); // room for the run-up
        yield* this.leap(this.hill, from, H + 20 * u, hop);
      } else {
        var step = (want < 0 ? b : want) > at ? 1 : -1, n = r[at + step];
        yield* this.leap(n, (step > 0 ? this.pos.s.x1 : this.pos.s.x0) - step * 11 * u, (step > 0 ? n.x0 : n.x1) + step * 14 * u, hop);
      }
    }
    yield* this.walk(x, gait);
  };
  // Sniff one card from the side the hound is on to the other.
  P.search = function* (s, quick, dir) {
    var m = 40 * this.scale, a = s.x0 + m, b = s.x1 - m, from = dir > 0 ? a : b, to = dir > 0 ? b : a;
    yield* this.go(s, from, quick ? 'trot' : 'walk');
    yield* this.face(dir);
    this.sniffing = { s: s, from: null };
    if (quick) yield* this.walk(to, 'hunt');
    else {
      var stops = [rand(0.28, 0.4), rand(0.62, 0.76), 1];
      for (var i = 0; i < 3; i++) {
        yield* this.walk(lerp(from, to, stops[i]), 'sniff');
        if (i < 2) { yield* this.wait(rand(0.9, 1.8), 'sniff'); if (Math.random() < 0.45) yield* this.wait(rand(0.8, 1.4), 'stand'); }
      }
    }
    yield* this.wait(0.35, 'sniff'); this.sniffing = null;
  };
  P.think = function* () {
    this.sniffing = null; this.warn = false;
    if (this.inside && this.state !== 'rest') { this.pos = { s: this.hill, x: this.doorR + 48 * this.scale, h: 0 }; this.dir = -1; this.dog.heading(0, -1, true); yield* this.leave(); }
    var r = this.row, i, b;
    if (this.state === 'rest') {
      if (!this.inside) { yield* this.go(this.hill, this.doorX - 40, 'trot'); yield* this.enter(); }
      for (;;) yield;
    }
    if (this.state === 'alert') {
      var k = this.cards.indexOf(this.alertCard), s = r.filter(function (c) { return c.i === k; })[0] || r[0];
      yield* this.go(s, lerp(s.x0, s.x1, 0.6), 'trot'); yield* this.face(-1);
      this.warn = true; this.sniffing = { s: s, from: null };
      yield* this.walk(lerp(s.x0, s.x1, 0.42), 'sniff'); yield* this.wait(1, 'sniff');
      for (;;) { yield* this.wait(rand(7, 10), 'point'); yield* this.wait(1.4, 'sniff'); }
    }
    if (this.state === 'scanning') for (;;) {
      for (i = 0; i < r.length; i++) yield* this.search(r[i], true, 1);
      for (i = r.length - 1; i >= 0; i--) yield* this.search(r[i], true, -1);
    }
    for (;;) { // idle: a slow round, then a nap by the tower
      b = this.below();
      for (i = b; i >= 0; i--) yield* this.search(r[i], false, -1);
      yield* this.face(1); yield* this.wait(rand(3, 5), 'sit');
      if (r.length > 1) {
        yield* this.go(r[Math.min(b + 1, r.length - 1)], r[Math.min(b + 1, r.length - 1)].x0 + 40, 'trot');
        for (i = b + 1; i < r.length; i++) yield* this.search(r[i], false, 1);
      }
      yield* this.go(this.hill, this.hill.x0 + 74 * this.scale, 'trot'); yield* this.face(-1);
      yield* this.wait(3, 'sit'); this.nap = true; yield* this.wait(rand(14, 20), 'lie'); this.nap = false; yield* this.wait(1.2, 'stand');
    }
  };
  // Through the doorway: the right jamb hides whatever part is still inside.
  P.leave = function* () { this.door = true; this.hidden = false; var x1 = this.hill.x1; this.hill.x1 = 1e6; this.inside = false; yield* this.walk(this.doorX - 58 * this.scale, 'walk'); this.hill.x1 = x1; this.door = false; };
  P.enter = function* () { this.door = true; var x1 = this.hill.x1; this.hill.x1 = 1e6; yield* this.walk(this.doorR + 48 * this.scale, 'walk'); this.hill.x1 = x1; this.door = false; this.hidden = true; this.inside = true; };

  P.step = function (dt) {
    var before = this.pos.x, petting = this.petT > 0 && !this.airborne;
    if (this.restart && !this.airborne && !this.door) { this.restart = false; this.nap = false; this.brain = this.think(); this.brain.next(); }
    if (petting) { this.petT -= dt; this.v = 0; } else this.brain.next(dt);
    this.turning = this.dog.heading(dt, this.dir);
    this.render(dt, petting ? 'happy' : this.pose, Math.abs(this.pos.x - before) / this.scale);
  };
  P.render = function (dt, name, moved, snap) {
    var pos = this.pos, y = pos.y != null ? pos.y + (pos.h || 0) : pos.s.y, on = this.sniffing, self = this;
    this.dog.update(dt, name, this.airborne ? 0 : moved, this.leaping, snap);
    var turn = Math.cos(this.dog.yaw.sho[0]);
    this.dog.place(pos.x, y, turn, this.scale, pos.h || 0, name === 'lie');
    this.dogSvg.style.display = this.hidden || (this.inside && !this.door) ? 'none' : '';
    this.layer.style.clipPath = this.door ? 'inset(-100px ' + f(this.rootW - this.doorR) + 'px -100px -100px)' : '';
    this.tower.update(dt, this.state);
    this.scans.forEach(function (s, i) {
      var active = on && on.s.i === i;
      s.classList.toggle('on', !!active); if (!active) return;
      s.classList.toggle('warn', !!self.warn);
      var nx = clamp(pos.x + self.dog.noseX * self.scale - on.s.x0, 0, on.s.x1 - on.s.x0);
      if (on.from == null) on.from = nx;
      on.min = Math.min(on.min == null ? nx : on.min, nx); on.max = Math.max(on.max == null ? nx : on.max, nx);
      s.glow.style.transform = s.dots.style.transform = 'translate3d(' + f(nx) + 'px,0,0)';
      s.line.style.transform = 'translate3d(' + f(on.min) + 'px,0,0) scaleX(' + f(on.max - on.min + 1) + ')';
    });
  };
  // Reduced motion: one calm still picture per state.
  P.still = function () {
    this.brain = this.think(); this.restart = false; this.sniffing = null; this.leaping = null; this.airborne = false; this.door = false; this.nap = false;
    this.inside = this.hidden = this.state === 'rest'; this.dir = -1; this.dog.heading(0, -1, true);
    this.pos = { s: this.hill, x: this.hill.x0 + 46 * this.scale, h: 0 }; this.tower.a = 0.5;
    this.render(0, this.petT > 0 ? 'happy' : this.state === 'alert' ? 'point' : this.state === 'scanning' ? 'sniff' : 'sit', 0, true); this.petT = 0;
  };
  P.play = function () {
    var self = this; cancelAnimationFrame(this.raf); this.raf = 0;
    if (this.dead || this.o.manual) return;
    if (this.motion.matches) { this.still(); return; }
    if (document.hidden || !this.seen) return;
    var last = null;
    this.raf = requestAnimationFrame(function tick(now) {
      if (last != null) self.step(Math.min((now - last) / 1000, 0.05));
      last = now; self.raf = requestAnimationFrame(tick);
    });
  };

  // Where the hound is, so that a new copy of the content can go on from there.
  P.where = function () {
    return { on: this.pos.s.hill ? 'hill' : this.row.indexOf(this.pos.s), x: this.pos.x, dir: this.dir, a: this.tower.a, inside: this.inside || !!this.door };
  };
  P.resume = function (at) {
    this.tower.a = at.a;
    var s = at.on === 'hill' ? this.hill : this.row[at.on];
    if (at.inside || !s || this.state === 'rest') return;
    this.pos = { s: s, x: clamp(at.x, s.x0, s.x1), h: 0, y: null }; this.dir = at.dir; this.dog.heading(0, at.dir, true); this.inside = false;
    if (this.motion.matches) this.still();
  };

  global.TowerHoundMascot = { init: function (options) { return new Mascot(options); } };

  /* ---------- the plugin's dashboard ---------- */
  // admin.js replaces .th-main after every action, on each tab, and marks a running scan on .th-app.
  var app = document.querySelector('.th-app');
  if (!global.towerhoundHound || !app || !global.ResizeObserver || !global.IntersectionObserver) return;
  var hound = null, last = null;
  function sync() {
    var main = app.querySelector('.th-main'), hero = main && main.querySelector('.th-hero[data-th-verdict]');
    if (hound && (hound.root !== main || !hero)) { last = hound.where(); hound.destroy(); hound = null; }
    if (!hero || !main.querySelector(DEFAULTS.targets)) return;
    var state = app.hasAttribute('data-th-running') ? 'scanning' : 'high' === hero.getAttribute('data-th-verdict') ? 'alert' : 'idle';
    if (hound) { hound.setState(state); return; }
    hound = new Mascot({ root: main, state: state, labels: global.towerhoundHound });
    if (last) hound.resume(last);
  }
  new MutationObserver(sync).observe(app, { childList: true, attributes: true, attributeFilter: ['data-th-running'] });
  sync();
})(window);
