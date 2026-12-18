/**
 * Renderer interaktif titik kurva eliptik atas medan prima E(F_p)
 * Mendukung Dark/Light theme, hover tooltip koordinat titik,
 * dan animasi halus 60fps (requestAnimationFrame) langkah Double-and-Add.
 */
const CurveVisualizer = (() => {
  let lastData = null;
  let lastGeometry = null;
  let hoverBound = false;
  let animFrameId = null;
  let isAnimating = false;

  function easeInOutCubic(t) {
    return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
  }

  function getPalette() {
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    if (isLight) {
      return {
        bg: "#f8fafd",
        grid: "#e2e8f0",
        axis: "#94a3b8",
        axisText: "#475569",
        title: "#0f172a",
        point: "#94a3b8",
        pointHover: "#0284c7",
        g: "#0284c7",
        a: "#059669",
        b: "#d97706",
        s: "#e11d48",
        trace: "#4f46e5",
        traceActive: "#0284c7",
        traceGlow: "rgba(2, 132, 199, 0.35)",
        labelBg: "rgba(255,255,255,0.92)",
        strokeRing: "#ffffff",
      };
    }
    return {
      bg: "#080f1e",
      grid: "rgba(148, 163, 184, 0.12)",
      axis: "rgba(148, 163, 184, 0.35)",
      axisText: "#94a3b8",
      title: "#e2e8f0",
      point: "rgba(148, 163, 184, 0.42)",
      pointHover: "#22d3ee",
      g: "#38bdf8",
      a: "#34d399",
      b: "#fbbf24",
      s: "#fb7185",
      trace: "rgba(129, 140, 248, 0.65)",
      traceActive: "#22d3ee",
      traceGlow: "rgba(34, 211, 238, 0.45)",
      labelBg: "rgba(15, 23, 42, 0.90)",
      strokeRing: "#0f172a",
    };
  }

  function computeGeometry(canvas, p) {
    const width = canvas.width;
    const height = canvas.height;
    const pad = { top: 30, right: 24, bottom: 38, left: 46 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;
    return {
      width,
      height,
      pad,
      plotW,
      plotH,
      mapX: (x) => pad.left + (x / (p - 1)) * plotW,
      mapY: (y) => pad.top + plotH - (y / (p - 1)) * plotH,
    };
  }

  function draw(canvas, data, options = {}) {
    if (!canvas || !data) return;
    lastData = data;

    const pal = getPalette();
    const p = data.curve.p;
    const geom = computeGeometry(canvas, p);
    lastGeometry = geom;

    const ctx = canvas.getContext("2d");
    const { width, height, pad, plotW, plotH, mapX, mapY } = geom;

    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = pal.bg;
    ctx.fillRect(0, 0, width, height);

    // Grid halus
    ctx.strokeStyle = pal.grid;
    ctx.lineWidth = 1;
    const ticks = 4;
    for (let i = 0; i <= ticks; i++) {
      const val = Math.round((p - 1) * (i / ticks));
      const gx = mapX(val);
      const gy = mapY(val);

      ctx.beginPath();
      ctx.moveTo(gx, pad.top);
      ctx.lineTo(gx, pad.top + plotH);
      ctx.stroke();

      ctx.beginPath();
      ctx.moveTo(pad.left, gy);
      ctx.lineTo(pad.left + plotW, gy);
      ctx.stroke();

      ctx.fillStyle = pal.axisText;
      ctx.font = "11px Consolas, monospace";
      ctx.textAlign = "center";
      ctx.fillText(String(val), gx, pad.top + plotH + 17);

      ctx.textAlign = "right";
      ctx.fillText(String(val), pad.left - 9, gy + 4);
    }

    // Garis simetri y = p / 2
    const midY = mapY(p / 2);
    ctx.save();
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = pal.axis;
    ctx.beginPath();
    ctx.moveTo(pad.left, midY);
    ctx.lineTo(pad.left + plotW, midY);
    ctx.stroke();
    ctx.restore();

    // Bingkai plot
    ctx.strokeStyle = pal.axis;
    ctx.lineWidth = 1.2;
    ctx.strokeRect(pad.left, pad.top, plotW, plotH);

    // Header persamaan kurva
    ctx.fillStyle = pal.title;
    ctx.font = "600 12px Segoe UI, sans-serif";
    ctx.textAlign = "left";
    ctx.fillText(
      `${data.curve.equation}  ·  |E(F_${p})| = ${data.curve.group_order_with_infinity} titik  ·  ord(G) = ${data.curve.generator_order}`,
      pad.left,
      18
    );

    // 1. Seluruh titik E(F_p)
    ctx.fillStyle = pal.point;
    for (const pt of data.all_points) {
      ctx.beginPath();
      ctx.arc(mapX(pt.x), mapY(pt.y), 3.3, 0, Math.PI * 2);
      ctx.fill();
    }

    // 2. Titik hover
    if (options.hoveredPoint) {
      const hp = options.hoveredPoint;
      ctx.beginPath();
      ctx.arc(mapX(hp.x), mapY(hp.y), 7, 0, Math.PI * 2);
      ctx.strokeStyle = pal.pointHover;
      ctx.lineWidth = 2;
      ctx.stroke();
    }

    // 3. Garis ECDH atau animasi gradual Double-and-Add
    const G = data.curve.generator;
    const QA = data.alice.public_point;
    const QB = data.bob.public_point;
    const S = data.shared_secret.alice_computed;

    function drawLink(p1, p2, color, dashed = true, lineW = 1.6) {
      if (!p1 || !p2 || p1.x === null || p2.x === null) return;
      ctx.save();
      ctx.strokeStyle = color;
      ctx.lineWidth = lineW;
      ctx.lineCap = "round";
      if (dashed) ctx.setLineDash([4, 4]);
      ctx.beginPath();
      ctx.moveTo(mapX(p1.x), mapY(p1.y));
      ctx.lineTo(mapX(p2.x), mapY(p2.y));
      ctx.stroke();
      ctx.restore();
    }

    if (options.animState) {
      const { completedSegments, activeSegment, progress, ripple } = options.animState;

      // Gambar segmen-segmen sebelumnya yang sudah selesai
      for (const seg of completedSegments) {
        drawLink(seg.from, seg.to, pal.trace, false, 2);
        // Titik singgah kecil
        ctx.beginPath();
        ctx.arc(mapX(seg.to.x), mapY(seg.to.y), 4.2, 0, Math.PI * 2);
        ctx.fillStyle = pal.trace;
        ctx.fill();
      }

      // Gambar segmen aktif yang bergerak gradual dari `from` ke `to`
      if (activeSegment && activeSegment.from && activeSegment.to) {
        const x1 = mapX(activeSegment.from.x);
        const y1 = mapY(activeSegment.from.y);
        const x2 = mapX(activeSegment.to.x);
        const y2 = mapY(activeSegment.to.y);

        const curX = x1 + (x2 - x1) * progress;
        const curY = y1 + (y2 - y1) * progress;

        // Panduan tipis tujuan
        ctx.save();
        ctx.strokeStyle = pal.traceGlow;
        ctx.lineWidth = 1.2;
        ctx.setLineDash([3, 5]);
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.lineTo(x2, y2);
        ctx.stroke();
        ctx.restore();

        // Garis utama bergerak dengan glow
        ctx.save();
        ctx.strokeStyle = pal.traceActive;
        ctx.lineWidth = 2.8;
        ctx.lineCap = "round";
        ctx.shadowColor = pal.traceActive;
        ctx.shadowBlur = 10;
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.lineTo(curX, curY);
        ctx.stroke();
        ctx.restore();

        // Ujung partikel bercahaya yang meluncur sepanjang garis
        ctx.save();
        ctx.beginPath();
        ctx.arc(curX, curY, 5.2, 0, Math.PI * 2);
        ctx.fillStyle = pal.traceActive;
        ctx.shadowColor = pal.traceActive;
        ctx.shadowBlur = 14;
        ctx.fill();
        ctx.lineWidth = 1.8;
        ctx.strokeStyle = "#ffffff";
        ctx.stroke();
        ctx.restore();

        // Label kecil operasi aktif di dekat ujung garis
        if (activeSegment.opLabel) {
          ctx.save();
          ctx.font = "700 10.5px Consolas, monospace";
          const txt = `${activeSegment.opLabel}`;
          const tw = ctx.measureText(txt).width;
          const bx = Math.min(Math.max(curX, pad.left + tw / 2 + 8), width - pad.right - tw / 2 - 8);
          const by = curY - 14 < pad.top + 14 ? curY + 20 : curY - 14;
          ctx.fillStyle = pal.labelBg;
          ctx.fillRect(bx - tw / 2 - 5, by - 10, tw + 10, 14);
          ctx.fillStyle = pal.traceActive;
          ctx.textAlign = "center";
          ctx.fillText(txt, bx, by + 1);
          ctx.restore();
        }
      }

      // Ripple ring halus saat tiba di titik tujuan
      if (ripple && ripple.point && ripple.point.x !== null) {
        const rx = mapX(ripple.point.x);
        const ry = mapY(ripple.point.y);
        ctx.save();
        ctx.beginPath();
        ctx.arc(rx, ry, 7 + ripple.t * 16, 0, Math.PI * 2);
        ctx.strokeStyle = pal.traceActive;
        ctx.globalAlpha = Math.max(0, 1 - ripple.t);
        ctx.lineWidth = 2.2;
        ctx.stroke();
        ctx.restore();
      }
    } else {
      drawLink(G, QA, "rgba(52, 211, 153, 0.55)");
      drawLink(G, QB, "rgba(251, 191, 36, 0.55)");
      drawLink(QA, S, "rgba(251, 113, 133, 0.65)");
      drawLink(QB, S, "rgba(251, 113, 133, 0.65)");
    }

    // 4. Marker titik kunci
    function drawMarker(pt, color, label, offsetY = -13, radius = 6.5) {
      if (!pt || pt.x === null || pt.y === null) return;
      const cx = mapX(pt.x);
      const cy = mapY(pt.y);

      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, radius + 4.5, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.globalAlpha = 0.22;
      ctx.fill();
      ctx.restore();

      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = pal.strokeRing;
      ctx.stroke();

      ctx.font = "700 11px Consolas, monospace";
      const labelText = `${label}(${pt.x},${pt.y})`;
      const textW = ctx.measureText(labelText).width;
      const lx = Math.min(
        Math.max(cx, pad.left + textW / 2 + 6),
        width - pad.right - textW / 2 - 6
      );
      const ly = cy + offsetY < pad.top + 14 ? cy + 20 : cy + offsetY;

      ctx.fillStyle = pal.labelBg;
      ctx.fillRect(lx - textW / 2 - 4, ly - 10, textW + 8, 14);
      ctx.fillStyle = color;
      ctx.textAlign = "center";
      ctx.fillText(labelText, lx, ly + 1);
    }

    drawMarker(G, pal.g, "G", -13);
    drawMarker(QA, pal.a, "QA", -13);
    drawMarker(QB, pal.b, "QB", 20);
    drawMarker(S, pal.s, "S", -15, 7.2);

    bindHover(canvas);
  }

  function bindHover(canvas) {
    if (hoverBound) return;
    hoverBound = true;
    const tooltip = document.getElementById("canvas-tooltip");

    canvas.addEventListener("mousemove", (e) => {
      if (isAnimating || !lastData || !lastGeometry || !tooltip) return;
      const rect = canvas.getBoundingClientRect();
      const scaleX = canvas.width / rect.width;
      const scaleY = canvas.height / rect.height;
      const mx = (e.clientX - rect.left) * scaleX;
      const my = (e.clientY - rect.top) * scaleY;

      let closest = null;
      let minDist = 14;
      for (const pt of lastData.all_points) {
        const dx = lastGeometry.mapX(pt.x) - mx;
        const dy = lastGeometry.mapY(pt.y) - my;
        const dist = Math.hypot(dx, dy);
        if (dist < minDist) {
          minDist = dist;
          closest = pt;
        }
      }

      if (closest) {
        const { p, a, b } = lastData.curve;
        const lhs = (closest.y * closest.y) % p;
        tooltip.innerHTML = `Titik <strong>(${closest.x}, ${closest.y})</strong><br/>${closest.y}² ≡ ${lhs} ≡ ${closest.x}³+${a}·${closest.x}+${b} (mod ${p})`;
        tooltip.style.left = `${Math.min(e.clientX - rect.left + 14, rect.width - 210)}px`;
        tooltip.style.top = `${Math.max(e.clientY - rect.top - 48, 8)}px`;
        tooltip.classList.remove("hidden");
        draw(canvas, lastData, { hoveredPoint: closest });
      } else if (!tooltip.classList.contains("hidden")) {
        tooltip.classList.add("hidden");
        draw(canvas, lastData);
      }
    });

    canvas.addEventListener("mouseleave", () => {
      if (tooltip) tooltip.classList.add("hidden");
      if (!isAnimating && lastData) draw(canvas, lastData);
    });
  }

  function animateTrace(canvas, data, onStep, onComplete) {
    stopAnimation();
    if (!canvas || !data) return;

    const steps = data.alice.scalar_mul_steps || [];
    const segments = [];
    let currentPt = data.curve.generator;

    // Susun setiap lompatan nyata (DOUBLE / ADD) menjadi segmen halus berurutan
    steps.forEach((step, stepIdx) => {
      for (const act of step.actions || []) {
        const target = act.result;
        if (!target || target.x === null) continue;
        if (currentPt.x === target.x && currentPt.y === target.y) {
          // Langkah pertama inisialisasi G (O + G = G), tetap tampilkan highlight singkat
          continue;
        }
        segments.push({
          from: currentPt,
          to: target,
          stepIdx,
          opLabel: `Step #${step.step} · ${act.type}`,
        });
        currentPt = target;
      }
    });

    // Tambahkan segmen penutup halus QA -> S untuk memperlihatkan hasil akhir ECDH
    const sharedPt = data.shared_secret?.alice_computed;
    if (sharedPt && sharedPt.x !== null && (currentPt.x !== sharedPt.x || currentPt.y !== sharedPt.y)) {
      segments.push({
        from: currentPt,
        to: sharedPt,
        stepIdx: steps.length - 1,
        opLabel: "ECDH · d_A·Q_B = S",
      });
    }

    if (!segments.length) {
      if (onComplete) onComplete();
      return;
    }

    isAnimating = true;
    const travelDurationMs = 680;
    const rippleDurationMs = 260;
    const segmentTotalMs = travelDurationMs + rippleDurationMs;

    let segIndex = 0;
    let segStartTime = null;
    const completedSegments = [];

    if (onStep) onStep(segments[0].stepIdx);

    function frame(now) {
      if (!isAnimating) return;
      if (segStartTime === null) segStartTime = now;

      const elapsed = now - segStartTime;
      const seg = segments[segIndex];

      if (elapsed < travelDurationMs) {
        const rawT = Math.min(1, elapsed / travelDurationMs);
        const easedT = easeInOutCubic(rawT);
        draw(canvas, data, {
          animState: {
            completedSegments,
            activeSegment: seg,
            progress: easedT,
            ripple: null,
          },
        });
      } else if (elapsed < segmentTotalMs) {
        const rippleT = Math.min(1, (elapsed - travelDurationMs) / rippleDurationMs);
        draw(canvas, data, {
          animState: {
            completedSegments,
            activeSegment: seg,
            progress: 1,
            ripple: { point: seg.to, t: rippleT },
          },
        });
      } else {
        completedSegments.push(seg);
        segIndex += 1;
        segStartTime = now;

        if (segIndex >= segments.length) {
          isAnimating = false;
          animFrameId = null;
          draw(canvas, data);
          if (onStep) onStep(-1);
          if (onComplete) onComplete();
          return;
        }

        if (onStep) onStep(segments[segIndex].stepIdx);
      }

      animFrameId = requestAnimationFrame(frame);
    }

    animFrameId = requestAnimationFrame(frame);
  }

  function stopAnimation() {
    isAnimating = false;
    if (animFrameId !== null) {
      cancelAnimationFrame(animFrameId);
      animFrameId = null;
    }
  }

  function redrawLast(canvas) {
    if (!isAnimating && lastData && canvas) {
      draw(canvas, lastData);
    }
  }

  return { draw, animateTrace, stopAnimation, redrawLast };
})();
