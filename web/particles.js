/**
 * FreeSend — Antigravity-style Interactive Particle Field
 * Weightless ink-colored dashes & dots on warm paper that swirl and repel
 * smoothly around the cursor/touch pointer, with transfer-activity energy boost.
 */

const canvas = document.getElementById('particleCanvas');
if (canvas) {
  const ctx = canvas.getContext('2d');
  const reducedMotionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');

  let activePalette = [
    'rgba(29, 78, 216, 0.42)',  // Cobalt ink
    'rgba(21, 128, 61, 0.36)',  // Sage stamp ink
    'rgba(180, 83, 9, 0.34)',   // Warm terracotta
    'rgba(87, 83, 78, 0.28)',   // Graphite
    'rgba(28, 25, 23, 0.24)',   // Deep charcoal
  ];

  let particlesEnabled = true;
  let particleStyle = 'dashes';
  let particleMode = 'repel';
  let densityFactor = 1.0;
  let speedScale = 1.0;
  let sizeScale = 1.0;

  let width = 0;
  let height = 0;
  let dpr = 1;
  let particles = [];
  let rafId = null;
  let transferBoost = false;
  let time = 0;

  const pointer = {
    x: -9999,
    y: -9999,
    vx: 0,
    vy: 0,
    active: false,
    radius: 155,
  };

  class Particle {
    constructor(x, y) {
      this.homeX = x;
      this.homeY = y;
      this.x = x;
      this.y = y;
      this.vx = (Math.random() - 0.5) * 0.4;
      this.vy = -0.15 - Math.random() * 0.35; // Antigravity upward drift
      this.size = 1.6 + Math.random() * 2.4;
      this.isDash = Math.random() > 0.32;
      this.dashLen = 5 + Math.random() * 7;
      this.angle = Math.random() * Math.PI * 2;
      this.spin = (Math.random() - 0.5) * 0.015;
      this.phase = Math.random() * Math.PI * 2;
      this.colorIndex = Math.floor(Math.random() * activePalette.length);
      this.color = activePalette[this.colorIndex];
    }

    update(dtScale) {
      // Gentle antigravity buoyancy + organic curl drift
      const speedMult = (transferBoost ? 2.1 : 1.0) * speedScale;
      const verticalBase = particleStyle === 'snow' ? 0.24 : -0.18;
      const driftX = Math.sin(time * 0.0008 + this.phase) * 0.16 * speedMult;
      const driftY = (verticalBase - Math.cos(time * 0.0007 + this.phase) * 0.1) * speedMult;

      this.vx += driftX * 0.06 * dtScale;
      this.vy += driftY * 0.06 * dtScale;

      // Soft spring pull toward home X so distribution stays balanced across viewport
      this.vx += (this.homeX - this.x) * 0.00065 * dtScale;

      // Pointer repulsion / magnetic attraction (signature Antigravity feel)
      if (pointer.active && particleMode !== 'ambient') {
        const dx = this.x - pointer.x;
        const dy = this.y - pointer.y;
        const distSq = dx * dx + dy * dy;
        const r = pointer.radius;
        if (distSq < r * r && distSq > 0.01) {
          const dist = Math.sqrt(distSq);
          const falloff = (r - dist) / r;
          const nx = dx / dist;
          const ny = dy / dist;

          const dirSign = particleMode === 'attract' ? -0.9 : 1.0;
          const push = falloff * falloff * 1.45 * dtScale * dirSign;
          const swirl = falloff * 0.55 * dtScale;
          this.vx += nx * push - ny * swirl + pointer.vx * falloff * 0.03 * dirSign;
          this.vy += ny * push + nx * swirl + pointer.vy * falloff * 0.03 * dirSign;

          // Align dashes tangentially near the cursor halo
          const targetAngle = Math.atan2(ny, nx) + Math.PI / 2;
          this.angle += (targetAngle - this.angle) * 0.12 * falloff;
        }
      }

      // Smooth damping
      this.vx *= 0.94;
      this.vy *= 0.94;

      this.x += this.vx * dtScale;
      this.y += this.vy * dtScale;
      this.angle += (this.spin + (this.vx + this.vy) * 0.01) * dtScale;

      // Wrap vertically when drifting off top/bottom
      if (this.y < -24) {
        this.y = height + 24;
        this.homeY = this.y;
      } else if (this.y > height + 24) {
        this.y = -24;
        this.homeY = this.y;
      }
      if (this.x < -24) this.x = width + 24;
      else if (this.x > width + 24) this.x = -24;
    }

    draw() {
      const color = activePalette[this.colorIndex % activePalette.length] || this.color;
      const sz = this.size * sizeScale;
      const dashLen = this.dashLen * sizeScale;
      ctx.fillStyle = color;
      ctx.strokeStyle = color;
      if (particleStyle === 'orbs' || particleStyle === 'snow') {
        ctx.save();
        ctx.globalAlpha = particleStyle === 'snow' ? 0.82 : 0.72;
        ctx.beginPath();
        ctx.arc(this.x, this.y, sz * (particleStyle === 'snow' ? 1.15 : 1.35), 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      } else if (particleStyle === 'constellation') {
        ctx.beginPath();
        ctx.arc(this.x, this.y, Math.max(1.5, sz * 0.85), 0, Math.PI * 2);
        ctx.fill();
      } else if (particleStyle === 'confetti') {
        ctx.save();
        ctx.translate(this.x, this.y);
        ctx.rotate(this.angle);
        ctx.globalAlpha = 0.84;
        ctx.fillRect(-sz * 1.4, -sz * 0.65, sz * 2.8, sz * 1.3);
        ctx.restore();
      } else if (particleStyle === 'sparks') {
        ctx.save();
        ctx.translate(this.x, this.y);
        ctx.rotate(this.angle);
        ctx.lineWidth = Math.max(1.1, sz * 0.45);
        ctx.lineCap = 'round';
        ctx.beginPath();
        ctx.moveTo(-dashLen * 0.72, 0);
        ctx.lineTo(dashLen * 0.72, 0);
        ctx.stroke();
        ctx.restore();
      } else if (this.isDash) {
        ctx.save();
        ctx.translate(this.x, this.y);
        ctx.rotate(this.angle);
        ctx.lineWidth = Math.max(1.4, sz * 0.68);
        ctx.lineCap = 'round';
        ctx.beginPath();
        ctx.moveTo(-dashLen * 0.5, 0);
        ctx.lineTo(dashLen * 0.5, 0);
        ctx.stroke();
        ctx.restore();
      } else {
        ctx.beginPath();
        ctx.arc(this.x, this.y, sz * 0.72, 0, Math.PI * 2);
        ctx.fill();
      }
    }
  }

  function resize() {
    width = window.innerWidth;
    height = window.innerHeight;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    buildParticles();
  }

  function buildParticles() {
    const area = width * height;
    const baseCount = Math.max(36, Math.min(125, Math.floor(area / 11500)));
    const count = Math.max(16, Math.min(260, Math.round(baseCount * densityFactor)));
    particles = [];
    for (let i = 0; i < count; i++) {
      particles.push(new Particle(Math.random() * width, Math.random() * height));
    }
  }

  function drawConstellationLinks() {
    if (particleStyle !== 'constellation' || particles.length < 2) return;
    const maxDist = 118;
    const maxDistSq = maxDist * maxDist;
    const strokeCol = activePalette[0] || 'rgba(29, 78, 216, 0.32)';
    ctx.save();
    ctx.strokeStyle = strokeCol;
    ctx.lineWidth = 1;
    for (let i = 0; i < particles.length; i++) {
      const a = particles[i];
      for (let j = i + 1; j < particles.length; j++) {
        const b = particles[j];
        const dx = a.x - b.x;
        const dy = a.y - b.y;
        const dSq = dx * dx + dy * dy;
        if (dSq < maxDistSq) {
          ctx.globalAlpha = (1 - Math.sqrt(dSq) / maxDist) * 0.35;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.stroke();
        }
      }
    }
    ctx.restore();
  }

  let lastFrame = performance.now();
  function renderFrame(now) {
    const dt = Math.min(34, now - lastFrame);
    lastFrame = now;
    time = now;
    const dtScale = dt / 16.667;

    ctx.clearRect(0, 0, width, height);
    for (let i = 0; i < particles.length; i++) {
      particles[i].update(dtScale);
    }
    drawConstellationLinks();
    for (let i = 0; i < particles.length; i++) {
      particles[i].draw();
    }

    pointer.vx *= 0.85;
    pointer.vy *= 0.85;
    rafId = requestAnimationFrame(renderFrame);
  }

  function drawStatic() {
    ctx.clearRect(0, 0, width, height);
    for (let i = 0; i < particles.length; i++) {
      particles[i].draw();
    }
  }

  function start() {
    stop();
    if (!particlesEnabled) {
      ctx.clearRect(0, 0, width, height);
      return;
    }
    if (reducedMotionQuery.matches) {
      drawStatic();
      return;
    }
    if (!document.hidden) {
      lastFrame = performance.now();
      rafId = requestAnimationFrame(renderFrame);
    }
  }

  function stop() {
    if (rafId !== null) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
  }

  window.addEventListener('resize', () => {
    resize();
    if (reducedMotionQuery.matches) drawStatic();
  });

  window.addEventListener('pointermove', (e) => {
    if (pointer.active) {
      pointer.vx = Math.max(-24, Math.min(24, e.clientX - pointer.x));
      pointer.vy = Math.max(-24, Math.min(24, e.clientY - pointer.y));
    }
    pointer.x = e.clientX;
    pointer.y = e.clientY;
    pointer.active = true;
  }, { passive: true });

  window.addEventListener('pointerleave', () => {
    pointer.active = false;
  });

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) stop();
    else start();
  });

  reducedMotionQuery.addEventListener('change', start);

  window.addEventListener('freesend:transfer-pulse', (e) => {
    transferBoost = Boolean(e.detail?.active);
  });

  window.addEventListener('freesend:theme-change', (e) => {
    const d = e.detail || {};
    let rebuild = false;
    if (Array.isArray(d.palette) && d.palette.length > 0) {
      activePalette = d.palette;
      for (const p of particles) {
        p.color = activePalette[p.colorIndex % activePalette.length];
      }
    }
    if (d.style && ['dashes', 'orbs', 'sparks', 'constellation', 'confetti', 'snow'].includes(d.style)) {
      particleStyle = d.style;
    }
    if (d.mode && ['repel', 'attract', 'ambient'].includes(d.mode)) {
      particleMode = d.mode;
    }
    if (typeof d.speed === 'number' && Number.isFinite(d.speed)) {
      speedScale = Math.max(0.2, Math.min(2.5, d.speed));
    }
    if (typeof d.scale === 'number' && Number.isFinite(d.scale)) {
      sizeScale = Math.max(0.6, Math.min(2.0, d.scale));
    }
    if (typeof d.radius === 'number' && Number.isFinite(d.radius)) {
      pointer.radius = Math.max(60, Math.min(260, d.radius));
    }
    const nextDensity =
      d.density === 'low' ? 0.55 : d.density === 'rich' ? 1.6 : d.density === 'dense' ? 2.2 : 1.0;
    if (nextDensity !== densityFactor) {
      densityFactor = nextDensity;
      rebuild = true;
    }
    if (typeof d.enabled === 'boolean') {
      particlesEnabled = d.enabled;
    }
    if (rebuild) buildParticles();
    start();
  });

  resize();
  start();
}
