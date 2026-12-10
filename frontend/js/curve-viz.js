/**
 * Renderer visualisasi titik kurva eliptik atas medan prima E(F_p)
 * menggunakan HTML5 Canvas tanpa dependensi eksternal.
 */
const CurveVisualizer = (() => {
  function draw(canvas, data) {
    if (!canvas || !data) return;
    const ctx = canvas.getContext("2d");
    const width = canvas.width;
    const height = canvas.height;
    const pad = { top: 26, right: 24, bottom: 38, left: 44 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    const p = data.curve.p;
    const mapX = (x) => pad.left + (x / (p - 1)) * plotW;
    const mapY = (y) => pad.top + plotH - (y / (p - 1)) * plotH;

    // Bersihkan canvas
    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = "#fcfdff";
    ctx.fillRect(0, 0, width, height);

    // Grid halus
    ctx.strokeStyle = "#e6ecf4";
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

      // Label sumbu
      ctx.fillStyle = "#64748b";
      ctx.font = "11px Consolas, monospace";
      ctx.textAlign = "center";
      ctx.fillText(String(val), gx, pad.top + plotH + 16);

      ctx.textAlign = "right";
      ctx.fillText(String(val), pad.left - 8, gy + 4);
    }

    // Garis simetri horizontal y = p/2 (menunjukkan pasangan P dan -P)
    const midY = mapY(p / 2);
    ctx.save();
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = "#cbd5e1";
    ctx.beginPath();
    ctx.moveTo(pad.left, midY);
    ctx.lineTo(pad.left + plotW, midY);
    ctx.stroke();
    ctx.restore();

    // Bingkai plot
    ctx.strokeStyle = "#94a3b8";
    ctx.lineWidth = 1.2;
    ctx.strokeRect(pad.left, pad.top, plotW, plotH);

    // Judul plot
    ctx.fillStyle = "#1e293b";
    ctx.font = "600 12px Segoe UI, sans-serif";
    ctx.textAlign = "left";
    ctx.fillText(
      `${data.curve.equation}  ·  |E(F_${p})| = ${data.curve.group_order_with_infinity} titik`,
      pad.left,
      16
    );

    // 1. Gambar seluruh titik kurva E(F_p)
    ctx.fillStyle = "#cbd5e1";
    for (const pt of data.all_points) {
      const cx = mapX(pt.x);
      const cy = mapY(pt.y);
      ctx.beginPath();
      ctx.arc(cx, cy, 3.2, 0, Math.PI * 2);
      ctx.fill();
    }

    // 2. Garis penghubung tipis dari G ke Q_A, Q_B, dan Shared Secret S
    const G = data.curve.generator;
    const QA = data.alice.public_point;
    const QB = data.bob.public_point;
    const S = data.shared_secret.alice_computed;

    function drawLink(p1, p2, color) {
      if (p1.x === null || p2.x === null) return;
      ctx.save();
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.4;
      ctx.setLineDash([3, 3]);
      ctx.beginPath();
      ctx.moveTo(mapX(p1.x), mapY(p1.y));
      ctx.lineTo(mapX(p2.x), mapY(p2.y));
      ctx.stroke();
      ctx.restore();
    }

    drawLink(G, QA, "rgba(21, 128, 61, 0.45)");
    drawLink(G, QB, "rgba(217, 119, 6, 0.45)");
    drawLink(QA, S, "rgba(220, 38, 38, 0.5)");
    drawLink(QB, S, "rgba(220, 38, 38, 0.5)");

    // 3. Highlight titik-titik kunci
    function drawMarker(pt, color, label, offsetY = -11) {
      if (!pt || pt.x === null || pt.y === null) return;
      const cx = mapX(pt.x);
      const cy = mapY(pt.y);

      ctx.beginPath();
      ctx.arc(cx, cy, 6.5, 0, Math.PI * 2);
      ctx.fillStyle = color;
      ctx.fill();
      ctx.lineWidth = 2;
      ctx.strokeStyle = "#ffffff";
      ctx.stroke();

      ctx.font = "700 11px Consolas, monospace";
      const labelText = `${label}(${pt.x},${pt.y})`;
      const textW = ctx.measureText(labelText).width;
      const lx = Math.min(Math.max(cx, pad.left + textW / 2 + 4), width - pad.right - textW / 2 - 4);
      const ly = cy + offsetY < pad.top + 12 ? cy + 18 : cy + offsetY;

      ctx.fillStyle = "rgba(255,255,255,0.88)";
      ctx.fillRect(lx - textW / 2 - 3, ly - 10, textW + 6, 13);

      ctx.fillStyle = color;
      ctx.textAlign = "center";
      ctx.fillText(labelText, lx, ly);
    }

    drawMarker(G, "#0f4c81", "G", -12);
    drawMarker(QA, "#15803d", "QA", -12);
    drawMarker(QB, "#d97706", "QB", 18);
    drawMarker(S, "#dc2626", "S", -14);
  }

  return { draw };
})();
