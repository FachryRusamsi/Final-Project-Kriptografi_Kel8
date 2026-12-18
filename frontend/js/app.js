/**
 * Pengendali antarmuka interaktif CurveSeal ECC Workbench.
 */
(() => {
  const PRESET_MESSAGES = {
    budget: {
      filename: "otorisasi_anggaran.txt",
      message:
        "Kepada Bob, berikut otorisasi transfer anggaran lab Kriptografi sebesar Rp 75.000.000 dengan kode verifikasi ITS-ECC-2026.",
    },
    medical: {
      filename: "rekam_medis_terenkripsi.txt",
      message:
        "RAHASIA MEDIS — ID Pasien: RM-2026-8841 | Hasil Lab: Normal | Dokter Penanggung Jawab: dr. Hendra Wijaya.",
    },
    contract: {
      filename: "nda_riset_kriptografi.txt",
      message:
        "Perjanjian Kerahasiaan Riset ECC (P-256 & Curve25519) berlaku mulai Desember 2026. Dokumen ini dilindungi tanda tangan digital.",
    },
  };

  const state = {
    suite: "P-256",
    revealPrivate: false,
    payloadMode: "text",
    selectedFile: null,
    systemInfo: null,
    lastSealResponse: null,
    originalEnvelope: null,
    lastToyEcdhData: null,
  };

  const $ = (id) => document.getElementById(id);

  // ---- Toast Notifications ----
  function showToast(msg, type = "info") {
    const container = $("toast-container");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    const icon = type === "success" ? "✓" : type === "error" ? "✕" : "i";
    toast.innerHTML = `<strong class="mono">${icon}</strong><span>${escapeHtml(msg)}</span>`;
    container.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transform = "translateX(16px)";
      toast.style.transition = "all 0.2s ease";
      setTimeout(() => toast.remove(), 220);
    }, 3800);
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function truncateMiddle(str, head = 18, tail = 14) {
    if (!str || str.length <= head + tail + 3) return str || "-";
    return `${str.slice(0, head)}…${str.slice(-tail)}`;
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  async function copyText(text, label = "Nilai") {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`${label} disalin ke clipboard.`, "success");
    } catch {
      showToast("Clipboard tidak tersedia pada konteks ini.", "error");
    }
  }

  function flipBase64Bit(b64, byteIndex = 0, mask = 0x01) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length || 1);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    bytes[byteIndex % bytes.length] ^= mask;
    let out = "";
    for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
    return btoa(out);
  }

  // ---- Theme Switcher ----
  function initTheme() {
    const saved = localStorage.getItem("curveseal-theme") || "dark";
    applyTheme(saved);
    $("btn-theme-toggle").addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme") || "dark";
      const next = current === "dark" ? "light" : "dark";
      applyTheme(next);
      localStorage.setItem("curveseal-theme", next);
      CurveVisualizer.redrawLast($("ecc-canvas"));
    });
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    const icon = $("theme-icon");
    if (icon) icon.textContent = theme === "dark" ? "☀" : "☾";
  }

  // ---- Animated Protocol Pipeline ----
  function animatePipeline(stepsOrder = ["keygen", "ecdh", "hkdf", "aead", "sign"]) {
    const nodes = document.querySelectorAll("#protocol-pipeline .pipeline-step");
    nodes.forEach((n) => n.classList.remove("pipe-active", "pipe-done"));

    stepsOrder.forEach((key, idx) => {
      const el = document.querySelector(`#protocol-pipeline .pipeline-step[data-pipe="${key}"]`);
      if (!el) return;
      setTimeout(() => {
        el.classList.add("pipe-active");
        setTimeout(() => {
          el.classList.remove("pipe-active");
          el.classList.add("pipe-done");
        }, 260);
      }, idx * 140);
    });
  }

  // ---- Navigation Tabs ----
  function initTabs() {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.tab;
        document.querySelectorAll(".tab-btn").forEach((b) => {
          b.classList.toggle("active", b === btn);
          b.setAttribute("aria-selected", String(b === btn));
        });
        document.querySelectorAll(".tab-panel").forEach((p) => {
          p.classList.toggle("active", p.id === `tab-${target}`);
        });
        if (target === "education") {
          loadToyEcdh();
        }
      });
    });
  }

  // ---- Segmented Curve Suite Switcher ----
  function initSuiteSwitcher() {
    document.querySelectorAll(".suite-segmented .seg-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const nextSuite = btn.dataset.suite;
        if (nextSuite === state.suite) return;
        state.suite = nextSuite;
        document.querySelectorAll(".suite-segmented .seg-btn").forEach((b) => {
          b.classList.toggle("active", b === btn);
        });
        renderSuiteSpecs();
        await loadKeys();
        showToast(`Beralih ke suite kurva ${state.suite}.`, "info");
      });
    });
  }

  // ---- System Info & Specs ----
  async function loadSystemInfo() {
    try {
      const info = await CurveSealAPI.getSystemInfo();
      state.systemInfo = info;
      renderSuiteSpecs();
      renderNistTable();
    } catch (err) {
      showToast(`Gagal memuat info sistem: ${err.message}`, "error");
    }
  }

  function renderSuiteSpecs() {
    if (!state.systemInfo) return;
    const spec = state.systemInfo.suites[state.suite];
    if (!spec) return;

    $("pipe-curve-name").textContent =
      state.suite === "P-256" ? "secp256r1 (256-bit)" : "Curve25519 (255-bit)";
    $("pipe-sig-name").textContent =
      state.suite === "P-256" ? "ECDSA-SHA256" : "Ed25519 (EdDSA)";
    $("spec-curve-subtitle").textContent = `${spec.display_name} · ${spec.standard}`;

    const rows = [
      ["Persamaan Kurva", spec.curve_form],
      ["Key Exchange", spec.key_exchange],
      ["Digital Signature", spec.signature],
      ["KDF + AEAD", `${spec.kdf} + ${spec.aead}`],
      ["Tingkat Keamanan", `${spec.security_bits}-bit (setara RSA-${spec.equivalent_rsa_bits})`],
      ...Object.entries(spec.parameters).map(([k, v]) => [`Parameter ${k}`, v]),
    ];

    $("spec-params-grid").innerHTML = rows
      .map(
        ([k, v]) => `
        <div class="kv-item">
          <span class="kv-k">${escapeHtml(k)}</span>
          <span class="kv-v">${escapeHtml(v)}</span>
          <button type="button" class="copy-mini" data-copy="${escapeHtml(v)}" data-copy-label="${escapeHtml(k)}">Salin</button>
        </div>`
      )
      .join("");
  }

  function renderNistTable() {
    if (!state.systemInfo) return;
    $("nist-comparison-body").innerHTML = state.systemInfo.ecc_vs_rsa_table
      .map(
        (r) => `
        <tr ${r.security_bits === 128 ? 'style="background:var(--primary-soft);font-weight:600;"' : ""}>
          <td class="mono">${r.security_bits} bit</td>
          <td class="mono">${r.ecc_key_bits} bit</td>
          <td class="mono">${r.rsa_key_bits} bit</td>
          <td class="mono">${r.key_ratio}</td>
          <td>${escapeHtml(r.status)}</td>
        </tr>`
      )
      .join("");
  }

  // ---- Step A: Keys ----
  async function loadKeys() {
    try {
      const data = await CurveSealAPI.listKeys(state.suite, state.revealPrivate);
      renderKeysGrid(data.identities);
    } catch (err) {
      showToast(`Gagal memuat kunci: ${err.message}`, "error");
    }
  }

  function renderKeysGrid(identities) {
    const grid = $("keys-grid");
    grid.innerHTML = identities
      .map((ident) => {
        const kex = ident.key_exchange;
        const sig = ident.signing;
        const fullPub =
          state.suite === "P-256"
            ? `x=${kex.public_point.x}, y=${kex.public_point.y}`
            : kex.public_point.raw_hex;
        const pubDisplay =
          state.suite === "P-256"
            ? `x: ${truncateMiddle(kex.public_point.x, 14, 10)}\ny: ${truncateMiddle(kex.public_point.y, 14, 10)}`
            : `raw: ${truncateMiddle(kex.public_point.raw_hex, 18, 12)} (32 B)`;

        const secretClass = kex.private_revealed ? "secret-revealed" : "";
        const roleClass = ident.role === "attacker" ? "role-attacker" : "";
        const avatarCls =
          ident.identity_id === "alice"
            ? "avatar-alice"
            : ident.identity_id === "bob"
            ? "avatar-bob"
            : "avatar-eve";
        const initial = ident.identity_id.slice(0, 1).toUpperCase();

        return `
          <div class="key-card ${roleClass}">
            <div class="key-card-head">
              <div class="key-avatar-wrap">
                <div class="key-avatar ${avatarCls}">${escapeHtml(initial)}</div>
                <div>
                  <div class="key-card-title">${escapeHtml(ident.display_name)}</div>
                  <span class="muted">${escapeHtml(kex.algorithm)} · ${escapeHtml(sig.algorithm)}</span>
                </div>
              </div>
              <button class="btn btn-secondary btn-xs btn-rotate-key" data-id="${escapeHtml(ident.identity_id)}">↻ Rotasi</button>
            </div>
            <div class="key-field">
              <div class="key-field-head">
                <span class="key-field-label">Public Point / Key (KEX)</span>
                <button type="button" class="copy-mini" data-copy="${escapeHtml(fullPub)}" data-copy-label="Public Key ${escapeHtml(ident.identity_id)}">Salin</button>
              </div>
              <div class="key-field-val" style="white-space:pre-wrap;">${escapeHtml(pubDisplay)}</div>
            </div>
            <div class="key-field">
              <div class="key-field-head">
                <span class="key-field-label">Signing Fingerprint (SHA-256)</span>
                <button type="button" class="copy-mini" data-copy="${escapeHtml(sig.fingerprint_sha256)}" data-copy-label="Fingerprint ${escapeHtml(ident.identity_id)}">Salin</button>
              </div>
              <div class="key-field-val">${escapeHtml(sig.fingerprint_sha256)}</div>
            </div>
            <div class="key-field">
              <span class="key-field-label">KEX Private Scalar ${kex.private_revealed ? "(DEMO REVEALED)" : "(MASKED)"}</span>
              <div class="key-field-val ${secretClass}">${escapeHtml(kex.private_scalar_preview)}</div>
            </div>
          </div>`;
      })
      .join("");

    grid.querySelectorAll(".btn-rotate-key").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.id;
        try {
          const res = await CurveSealAPI.rotateKey(state.suite, id, state.revealPrivate);
          showToast(res.message, "success");
          await loadKeys();
        } catch (err) {
          showToast(err.message, "error");
        }
      });
    });
  }

  // ---- Payload Mode, Presets & Drag-and-Drop ----
  function initPayloadControls() {
    document.querySelectorAll(".mode-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.payloadMode = btn.dataset.payloadMode;
        document.querySelectorAll(".mode-btn").forEach((b) => b.classList.toggle("active", b === btn));
        $("payload-text-panel").classList.toggle("hidden", state.payloadMode !== "text");
        $("payload-file-panel").classList.toggle("hidden", state.payloadMode !== "file");
      });
    });

    document.querySelectorAll(".chip-btn[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = PRESET_MESSAGES[btn.dataset.preset];
        if (!preset) return;
        $("seal-message").value = preset.message;
        $("seal-filename").value = preset.filename;
        showToast(`Preset "${btn.textContent}" dimuat.`, "info");
      });
    });

    const dropzone = $("file-dropzone");
    const fileInput = $("seal-file-input");

    function updateDropzone(file) {
      state.selectedFile = file || null;
      if (file) {
        $("dropzone-filename").textContent = file.name;
        $("dropzone-filesize").textContent = `${formatBytes(file.size)} · ${file.type || "application/octet-stream"}`;
        $("dropzone-empty").classList.add("hidden");
        $("dropzone-selected").classList.remove("hidden");
      } else {
        fileInput.value = "";
        $("dropzone-empty").classList.remove("hidden");
        $("dropzone-selected").classList.add("hidden");
      }
    }

    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) {
        updateDropzone(fileInput.files[0]);
      }
    });

    ["dragenter", "dragover"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.add("drag-over");
      });
    });
    ["dragleave", "drop"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.remove("drag-over");
      });
    });
    dropzone.addEventListener("drop", (e) => {
      const file = e.dataTransfer?.files?.[0];
      if (file) updateDropzone(file);
    });

    $("btn-clear-file").addEventListener("click", (e) => {
      e.stopPropagation();
      updateDropzone(null);
    });
  }

  // ---- Step B: Seal Payload ----
  async function handleSeal() {
    const senderId = $("seal-sender").value;
    const recipientId = $("seal-recipient").value;

    const btn = $("btn-seal-envelope");
    btn.disabled = true;
    btn.classList.add("is-loading");
    btn.textContent = "Memproses ECC...";

    try {
      let result;
      if (state.payloadMode === "text") {
        const message = $("seal-message").value;
        if (!message.trim()) throw new Error("Pesan tidak boleh kosong.");
        result = await CurveSealAPI.sealMessage({
          suite: state.suite,
          sender_id: senderId,
          recipient_id: recipientId,
          message,
          filename: $("seal-filename").value.trim() || "pesan_rahasia.txt",
          reveal_ephemeral_secrets: state.revealPrivate,
        });
      } else {
        const file = state.selectedFile || $("seal-file-input").files?.[0];
        if (!file) throw new Error("Silakan pilih atau tarik file terlebih dahulu.");
        result = await CurveSealAPI.sealFile({
          suite: state.suite,
          senderId,
          recipientId,
          file,
          revealSecrets: state.revealPrivate,
        });
      }

      state.lastSealResponse = result;
      state.originalEnvelope = JSON.parse(JSON.stringify(result.envelope));

      animatePipeline(["keygen", "ecdh", "hkdf", "aead", "sign"]);
      renderSealResult(result);

      $("open-verify-sender").value = senderId;
      $("open-decrypt-recipient").value = recipientId;
      $("open-envelope-textarea").value = JSON.stringify(result.envelope, null, 2);
      $("btn-open-envelope").disabled = false;
      $("btn-send-to-tamper").disabled = false;
      $("open-status-badge").className = "badge badge-info";
      $("open-status-badge").textContent = "Siap Diverifikasi";
      $("open-result-box").classList.add("hidden");

      showToast(
        `Envelope terenkripsi & bertanda tangan (${state.suite}) dalam ${result.timings_ms.total} ms.`,
        "success"
      );
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.classList.remove("is-loading");
      btn.innerHTML = "<span>🔒 Enkripsi &amp; Tanda Tangani (Seal)</span>";
    }
  }

  function renderSealResult(res) {
    const ins = res.inspection;
    const t = res.timings_ms;
    const ephFull =
      state.suite === "P-256"
        ? `x=${ins.ephemeral_public_key.x}, y=${ins.ephemeral_public_key.y}`
        : ins.ephemeral_public_key.raw_hex;
    const ephDisplay =
      state.suite === "P-256"
        ? `x=${truncateMiddle(ins.ephemeral_public_key.x, 12, 8)}, y=${truncateMiddle(ins.ephemeral_public_key.y, 12, 8)}`
        : truncateMiddle(ins.ephemeral_public_key.raw_hex, 20, 14);

    const rows = [
      ["Ephemeral PubKey Q_e", ephDisplay, ephFull],
      ["ECDH Shared Secret", ins.shared_secret_preview, ins.shared_secret_preview],
      ["SHA-256(Shared Secret)", truncateMiddle(ins.shared_secret_sha256, 20, 16), ins.shared_secret_sha256],
      ["Derived AES-256 Key", ins.derived_aes_key_preview, ins.derived_aes_key_preview],
      ["AES-GCM Nonce (96-bit)", ins.nonce_hex, ins.nonce_hex],
      ["AES-GCM Auth Tag (128-bit)", ins.auth_tag_hex, ins.auth_tag_hex],
      ["Ciphertext", `${truncateMiddle(ins.ciphertext_hex_preview, 22, 12)} (${ins.ciphertext_bytes} B)`, ins.ciphertext_hex_preview],
      [
        `Signature (${res.envelope.signature.algorithm})`,
        `${truncateMiddle(ins.signature_hex, 20, 14)} (${ins.signature_bytes} B)`,
        ins.signature_hex,
      ],
      [
        "Rincian Waktu (ms)",
        `Eph ${t.ephemeral_keygen} · ECDH ${t.ecdh_exchange} · HKDF ${t.hkdf_derive} · GCM ${t.aes_gcm_encrypt} · Sign ${t.digital_sign}`,
        null,
      ],
    ];

    $("seal-total-time").textContent = `Total ${t.total} ms`;
    $("seal-inspection-grid").innerHTML = rows
      .map(
        ([k, v, raw]) => `
        <div class="kv-item">
          <span class="kv-k">${escapeHtml(k)}</span>
          <span class="kv-v">${escapeHtml(v)}</span>
          ${raw ? `<button type="button" class="copy-mini" data-copy="${escapeHtml(raw)}" data-copy-label="${escapeHtml(k)}">Salin</button>` : "<span></span>"}
        </div>`
      )
      .join("");

    $("seal-envelope-json").textContent = JSON.stringify(res.envelope, null, 2);
    $("seal-result-box").classList.remove("hidden");
  }

  // ---- Step C: Open Envelope ----
  async function handleOpen() {
    const rawJson = $("open-envelope-textarea").value.trim();
    if (!rawJson) return;

    let envelope;
    try {
      envelope = JSON.parse(rawJson);
    } catch {
      showToast("Format JSON envelope tidak valid.", "error");
      return;
    }

    const btn = $("btn-open-envelope");
    btn.disabled = true;
    btn.classList.add("is-loading");
    btn.textContent = "Memverifikasi...";

    try {
      const res = await CurveSealAPI.openEnvelope({
        envelope,
        sender_verify_id: $("open-verify-sender").value,
        recipient_decrypt_id: $("open-decrypt-recipient").value,
        reveal_ephemeral_secrets: state.revealPrivate,
        continue_on_signature_failure: false,
      });
      if (res.verified) {
        animatePipeline(["sign", "ecdh", "hkdf", "aead"]);
      }
      renderOpenResult(res);
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.classList.remove("is-loading");
      btn.textContent = "✓ Verifikasi Signature & Dekripsi";
    }
  }

  function renderOpenResult(res) {
    const st = res.stages;
    const badge = $("open-status-badge");
    badge.className = res.verified ? "badge badge-success" : "badge badge-danger";
    badge.textContent = res.verified ? "TERVERIFIKASI & UTUH" : `DITOLAK (${st.failure_layer})`;

    $("open-total-time").textContent = `Total ${res.timings_ms.total} ms`;
    $("open-stages-list").innerHTML = `
      <div class="stage-item ${st.signature_verified ? "ok" : "fail"}">
        <strong>1. Digital Signature</strong><br/>
        ${st.signature_verified ? "✓ VALID (Autentik)" : "✕ GAGAL / PALSU"}
      </div>
      <div class="stage-item ${st.ecdh_completed ? "ok" : ""}">
        <strong>2. ECDH &amp; HKDF</strong><br/>
        ${st.ecdh_completed ? "✓ Shared Secret Dihitung" : "— Dihentikan (Fail-Fast)"}
      </div>
      <div class="stage-item ${st.gcm_authenticated ? "ok" : st.ecdh_completed ? "fail" : ""}">
        <strong>3. AES-256-GCM Tag</strong><br/>
        ${st.gcm_authenticated ? "✓ VALID & Didekripsi" : st.ecdh_completed ? "✕ INVALID TAG" : "— Tidak Dijalankan"}
      </div>
    `;

    const matchBox = $("open-shared-match");
    const senderSecretHash = state.lastSealResponse?.inspection?.shared_secret_sha256;
    const recipSecretHash = res.inspection?.shared_secret_sha256;
    if (senderSecretHash && recipSecretHash) {
      const equal = senderSecretHash === recipSecretHash;
      matchBox.classList.remove("hidden");
      matchBox.innerHTML = equal
        ? `<strong>Bukti Kesamaan ECDH:</strong> SHA-256(S<sub>Pengirim</sub>) == SHA-256(S<sub>Penerima</sub>) = <code>${escapeHtml(recipSecretHash.slice(0, 30))}…</code>`
        : `<strong>ECDH Mismatch:</strong> Shared secret penerima berbeda (kunci privat penerima tidak cocok).`;
    } else {
      matchBox.classList.add("hidden");
    }

    const ptBox = $("open-plaintext-box");
    const failBox = $("open-failure-box");

    if (res.verified) {
      failBox.classList.add("hidden");
      ptBox.classList.remove("hidden");
      if (res.payload_type === "file" && res.plaintext_b64) {
        ptBox.innerHTML = `
          <div><strong>File berhasil didekripsi &amp; diverifikasi:</strong> <code>${escapeHtml(res.filename)}</code> (${escapeHtml(res.mime_type)})</div>
          <div style="margin-top:10px;">
            <button id="btn-download-decrypted-file" class="btn btn-primary btn-sm">⬇ Unduh File Terdekripsi</button>
          </div>`;
        $("btn-download-decrypted-file").addEventListener("click", () => {
          const bin = atob(res.plaintext_b64);
          const arr = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
          const blob = new Blob([arr], { type: res.mime_type || "application/octet-stream" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = res.filename || "decrypted_file.bin";
          a.click();
          URL.revokeObjectURL(url);
        });
      } else {
        ptBox.innerHTML = `<strong>Plaintext Terdekripsi (${escapeHtml(res.filename || "pesan")}):</strong>\n${escapeHtml(res.plaintext_text)}`;
      }
      showToast("Signature valid dan payload berhasil didekripsi utuh.", "success");
    } else {
      ptBox.classList.add("hidden");
      failBox.classList.remove("hidden");
      failBox.innerHTML = `<strong>Verifikasi Ditolak pada Lapisan ${escapeHtml(st.failure_layer)}:</strong><br/>${escapeHtml(st.failure_reason)}`;
      showToast(`Verifikasi ditolak pada lapisan ${st.failure_layer}.`, "error");
    }

    $("open-result-box").classList.remove("hidden");
  }

  // ---- Tab 2: Security Simulation & Tamper Lab ----
  async function runSecuritySuite() {
    const btn = $("btn-run-security");
    btn.disabled = true;
    btn.classList.add("is-loading");
    btn.textContent = "Menjalankan 7 Uji...";
    try {
      const report = await CurveSealAPI.runSecuritySuite(state.suite);
      renderSecurityReport(report);
      showToast(
        `Simulasi keamanan selesai: ${report.passed_cases}/${report.total_cases} skenario PASS.`,
        "success"
      );
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.classList.remove("is-loading");
      btn.textContent = "▶ Jalankan 7 Uji Keamanan";
    }
  }

  function renderSecurityReport(report) {
    const strip = $("security-summary-strip");
    strip.classList.remove("hidden");
    const avgLatency = (
      report.cases.reduce((acc, c) => acc + c.latency_ms, 0) / report.cases.length
    ).toFixed(3);

    strip.innerHTML = `
      <div class="kpi-card kpi-success">
        <span class="kpi-label">Tingkat Kelulusan</span>
        <span class="kpi-value">${report.passed_cases} / ${report.total_cases}</span>
        <span class="kpi-sub">${report.all_passed ? "100% Terlindungi" : "Periksa detail"}</span>
      </div>
      <div class="kpi-card kpi-primary">
        <span class="kpi-label">Curve Suite</span>
        <span class="kpi-value">${escapeHtml(report.suite)}</span>
        <span class="kpi-sub">128-bit Security Level</span>
      </div>
      <div class="kpi-card kpi-cyan">
        <span class="kpi-label">Rata-rata Deteksi</span>
        <span class="kpi-value">${avgLatency} ms</span>
        <span class="kpi-sub">Per skenario verifikasi</span>
      </div>
      <div class="kpi-card kpi-warn">
        <span class="kpi-label">Pertahanan Berlapis</span>
        <span class="kpi-value">2 Layer</span>
        <span class="kpi-sub">Signature + AES-256-GCM</span>
      </div>
    `;

    $("security-results-body").innerHTML = report.cases
      .map(
        (c) => `
        <tr>
          <td class="mono">${escapeHtml(c.case_id)}</td>
          <td>
            <strong>${escapeHtml(c.name)}</strong><br/>
            <span class="muted">${escapeHtml(c.attack_vector)}</span>
          </td>
          <td><span class="badge ${c.signature_verified ? "badge-success" : "badge-danger"}">${c.signature_verified ? "VALID" : "REJECTED"}</span></td>
          <td><span class="badge ${c.gcm_authenticated ? "badge-success" : "badge-danger"}">${c.gcm_authenticated ? "VALID" : "INVALID TAG"}</span></td>
          <td class="mono">${escapeHtml(c.all_triggered_layers.join(" + ") || "NONE (VALID)")}</td>
          <td class="mono">${c.latency_ms} ms</td>
          <td><span class="badge ${c.test_passed ? "badge-success" : "badge-danger"}">${c.test_passed ? "PASS" : "FAIL"}</span></td>
        </tr>`
      )
      .join("");
  }

  async function ensureTamperEnvelope() {
    if (state.originalEnvelope && state.originalEnvelope.header.suite === state.suite) {
      return;
    }
    const sealed = await CurveSealAPI.sealMessage({
      suite: state.suite,
      sender_id: "alice",
      recipient_id: "bob",
      message: "Pesan uji Tamper Lab CurveSeal untuk demonstrasi integritas ECC.",
      filename: "dokumen_uji.txt",
    });
    state.lastSealResponse = sealed;
    state.originalEnvelope = JSON.parse(JSON.stringify(sealed.envelope));
  }

  async function executeInteractiveTamper(action, clickedBtn = null) {
    document.querySelectorAll(".tamper-card-btn").forEach((b) =>
      b.classList.toggle("active-attack", b === clickedBtn)
    );

    try {
      await ensureTamperEnvelope();
      const env = JSON.parse(JSON.stringify(state.originalEnvelope));
      let verifyId = env.header.sender_id;
      let decryptId = env.header.recipient_id;
      let desc = "";
      let diffBefore = "";
      let diffAfter = "";

      if (action === "flip-ct") {
        diffBefore = `ciphertext_b64: ${truncateMiddle(env.crypto.ciphertext_b64, 24, 16)}`;
        env.crypto.ciphertext_b64 = flipBase64Bit(env.crypto.ciphertext_b64, 0, 0x01);
        diffAfter = `ciphertext_b64: ${truncateMiddle(env.crypto.ciphertext_b64, 24, 16)}  (bit #0 dibalik)`;
        desc = "Membalik 1 bit pada byte pertama Ciphertext (bit-flip attack).";
      } else if (action === "flip-tag") {
        diffBefore = `auth_tag_b64: ${env.crypto.auth_tag_b64}`;
        env.crypto.auth_tag_b64 = flipBase64Bit(env.crypto.auth_tag_b64, 2, 0x80);
        diffAfter = `auth_tag_b64: ${env.crypto.auth_tag_b64}  (byte #2 diubah)`;
        desc = "Mengubah 1 bit pada AES-256-GCM Authentication Tag 128-bit.";
      } else if (action === "tamper-aad") {
        diffBefore = `header.filename: "${env.header.filename}"`;
        env.header.filename = "dokumen_palsu_diubah_penyerang.txt";
        diffAfter = `header.filename: "${env.header.filename}"`;
        desc = "Mengubah metadata header (filename) yang diikat ke AAD & transcript.";
      } else if (action === "forge-sig") {
        diffBefore = `signature: ${truncateMiddle(env.signature.value_b64, 24, 16)}`;
        env.signature.value_b64 = flipBase64Bit(env.signature.value_b64, 8, 0x10);
        diffAfter = `signature: ${truncateMiddle(env.signature.value_b64, 24, 16)}  (byte #8 dipalsukan)`;
        desc = "Memodifikasi 1 bit pada nilai tanda tangan digital ECDSA/Ed25519.";
      } else if (action === "wrong-pub") {
        diffBefore = `sender_verify_key: ${verifyId} (kunci publik sah)`;
        verifyId = "eve";
        diffAfter = `sender_verify_key: eve (impersonation)`;
        desc = "Memverifikasi tanda tangan Alice menggunakan kunci publik Eve.";
      } else if (action === "wrong-priv") {
        diffBefore = `recipient_decrypt_key: ${decryptId} (kunci privat sah)`;
        decryptId = "eve";
        diffAfter = `recipient_decrypt_key: eve (pihak tidak berwenang)`;
        desc = "Mencoba mendekripsi envelope milik Bob menggunakan kunci privat Eve.";
      } else {
        desc = "Envelope dikembalikan ke kondisi asli tanpa modifikasi.";
      }

      const res = await CurveSealAPI.openEnvelope({
        envelope: env,
        sender_verify_id: verifyId,
        recipient_decrypt_id: decryptId,
        continue_on_signature_failure: true,
      });

      const st = res.stages;
      const diffHtml =
        diffBefore && diffAfter
          ? `<div class="diff-box">
               <div class="diff-row diff-before">− ASLI &nbsp;&nbsp;&nbsp;: ${escapeHtml(diffBefore)}</div>
               <div class="diff-row diff-after">+ MUTASI : ${escapeHtml(diffAfter)}</div>
             </div>`
          : "";

      $("tamper-live-result").innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
          <strong>${escapeHtml(desc)}</strong>
          <span class="badge ${res.verified ? "badge-success" : "badge-danger"}">
            ${res.verified ? "✓ VALID & DIDEKRIPSI" : `✕ SERANGAN TERDETEKSI (${escapeHtml(st.failure_layer)})`}
          </span>
        </div>
        ${diffHtml}
        <div class="stage-list">
          <div class="stage-item ${st.signature_verified ? "ok" : "fail"}">
            <strong>Lapisan Signature:</strong><br/>${st.signature_verified ? "✓ VALID" : "✕ GAGAL (TERDETEKSI)"}
          </div>
          <div class="stage-item ${st.gcm_authenticated ? "ok" : "fail"}">
            <strong>Lapisan AES-GCM Tag/AAD:</strong><br/>${st.gcm_authenticated ? "✓ VALID" : "✕ INVALID TAG (TERDETEKSI)"}
          </div>
          <div class="stage-item">
            <strong>Latensi Verifikasi:</strong><br/><span class="mono">${res.timings_ms.total} ms</span>
          </div>
        </div>
        <p class="muted">${escapeHtml(st.failure_reason || "Envelope autentik: tanda tangan valid dan plaintext berhasil dipulihkan utuh.")}</p>
      `;
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // ---- Tab 3: Benchmark ----
  function getBenchmarkConfig() {
    return {
      iterations: Math.max(5, Math.min(200, Number($("bench-iterations").value) || 30)),
      payload_bytes: Number($("bench-payload").value) || 1024,
      include_rsa: $("bench-include-rsa").checked,
    };
  }

  async function runBenchmark() {
    const btn = $("btn-run-benchmark");
    btn.disabled = true;
    btn.classList.add("is-loading");
    btn.textContent = "Mengukur Performa...";
    try {
      const cfg = getBenchmarkConfig();
      const report = await CurveSealAPI.runBenchmark(cfg);
      renderBenchmark(report);
      showToast(`Benchmark selesai (${cfg.iterations} iterasi ECC, payload ${formatBytes(cfg.payload_bytes)}).`, "success");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.classList.remove("is-loading");
      btn.textContent = "⚡ Jalankan Benchmark";
    }
  }

  function renderBarChart(containerId, items) {
    const el = $(containerId);
    const maxVal = Math.max(...items.map((i) => i.mean_ms), 0.01);
    el.innerHTML = items
      .map((item) => {
        const ratio = Math.max(3, Math.round((Math.sqrt(item.mean_ms) / Math.sqrt(maxVal)) * 100));
        const colorCls =
          item.family === "P-256"
            ? "ecc-p256"
            : item.family === "CURVE25519"
            ? "ecc-25519"
            : "rsa";
        return `
          <div class="bar-row" title="${escapeHtml(item.operation)} | Median: ${item.median_ms} ms | P95: ${item.p95_ms} ms | ${item.ops_per_sec} ops/s">
            <span class="bar-label">${escapeHtml(item.family)} · ${escapeHtml(item.operation_code)}</span>
            <div class="bar-track"><div class="bar-fill ${colorCls}" style="width:${ratio}%"></div></div>
            <span class="bar-val">${item.mean_ms.toFixed(3)} ms</span>
          </div>`;
      })
      .join("");
  }

  function renderBenchmark(report) {
    $("bench-charts-grid").classList.remove("hidden");
    $("bench-sizes-section").classList.remove("hidden");

    const findOp = (fam, op) =>
      report.benchmarks.find((r) => r.family === fam && r.operation_code === op);

    const p256Kg = findOp("P-256", "keygen");
    const p256Sign = findOp("P-256", "sign");
    const p256Seal = findOp("P-256", "hybrid_seal");
    const rsa3072Kg = findOp("RSA-3072", "keygen");
    const rsa3072Sign = findOp("RSA-3072", "sign");
    const c25519Size = report.size_comparison.find((s) => s.algorithm.startsWith("Curve25519"));
    const rsa3072Size = report.size_comparison.find((s) => s.algorithm.startsWith("RSA-3072"));

    const kpiStrip = $("bench-kpi-strip");
    kpiStrip.classList.remove("hidden");
    if (rsa3072Kg && p256Kg && rsa3072Sign && p256Sign && c25519Size && rsa3072Size) {
      const kgSpeedup = Math.round(rsa3072Kg.mean_ms / Math.max(p256Kg.mean_ms, 0.0001));
      const signSpeedup = (rsa3072Sign.mean_ms / Math.max(p256Sign.mean_ms, 0.0001)).toFixed(1);
      const sizeSaved = Math.round(
        (1 - c25519Size.public_key_der_bytes / rsa3072Size.public_key_der_bytes) * 100
      );
      kpiStrip.innerHTML = `
        <div class="kpi-card kpi-primary">
          <span class="kpi-label">KeyGen Speedup</span>
          <span class="kpi-value">${kgSpeedup.toLocaleString("id-ID")}×</span>
          <span class="kpi-sub">P-256 vs RSA-3072 (128-bit)</span>
        </div>
        <div class="kpi-card kpi-cyan">
          <span class="kpi-label">Signing Speedup</span>
          <span class="kpi-value">${signSpeedup}×</span>
          <span class="kpi-sub">ECDSA P-256 vs RSA-3072</span>
        </div>
        <div class="kpi-card kpi-success">
          <span class="kpi-label">Hemat Ukuran PubKey</span>
          <span class="kpi-value">-${sizeSaved}%</span>
          <span class="kpi-sub">${c25519Size.public_key_der_bytes} B vs ${rsa3072Size.public_key_der_bytes} B (DER)</span>
        </div>
        <div class="kpi-card kpi-warn">
          <span class="kpi-label">Throughput Hybrid Seal</span>
          <span class="kpi-value">${Math.round(p256Seal.ops_per_sec).toLocaleString("id-ID")}/s</span>
          <span class="kpi-sub">Mean ${p256Seal.mean_ms.toFixed(3)} ms / amplop</span>
        </div>
      `;
    } else if (p256Seal) {
      kpiStrip.innerHTML = `
        <div class="kpi-card kpi-primary">
          <span class="kpi-label">P-256 KeyGen</span>
          <span class="kpi-value">${p256Kg.mean_ms.toFixed(3)} ms</span>
          <span class="kpi-sub">${p256Kg.ops_per_sec.toLocaleString("id-ID")} ops/s</span>
        </div>
        <div class="kpi-card kpi-cyan">
          <span class="kpi-label">P-256 Hybrid Seal</span>
          <span class="kpi-value">${p256Seal.mean_ms.toFixed(3)} ms</span>
          <span class="kpi-sub">${p256Seal.ops_per_sec.toLocaleString("id-ID")} amplop/s</span>
        </div>
      `;
    }

    const keygenRows = report.benchmarks.filter((r) => r.operation_code === "keygen");
    const opsRows = report.benchmarks.filter((r) =>
      ["key_exchange", "sign", "verify", "hybrid_seal", "hybrid_open"].includes(r.operation_code)
    );

    renderBarChart("chart-keygen", keygenRows);
    renderBarChart("chart-ops", opsRows);

    $("bench-sizes-body").innerHTML = report.size_comparison
      .map(
        (s) => `
        <tr>
          <td><strong>${escapeHtml(s.algorithm)}</strong></td>
          <td class="mono">${s.security_bits}-bit</td>
          <td class="mono">${s.key_size_bits} bit</td>
          <td class="mono">${s.public_key_der_bytes} byte</td>
          <td class="mono">${s.signature_bytes} byte</td>
        </tr>`
      )
      .join("");

    $("bench-table-body").innerHTML = report.benchmarks
      .map(
        (r) => `
        <tr>
          <td><span class="badge ${r.family.startsWith("RSA") ? "badge-warn" : "badge-info"}">${escapeHtml(r.family)}</span></td>
          <td>${escapeHtml(r.operation)}</td>
          <td class="mono">${r.iterations}</td>
          <td class="mono"><strong>${r.mean_ms.toFixed(4)}</strong></td>
          <td class="mono">${r.median_ms.toFixed(4)}</td>
          <td class="mono">${r.p95_ms.toFixed(4)}</td>
          <td class="mono">${r.ops_per_sec.toLocaleString("id-ID")}</td>
        </tr>`
      )
      .join("");
  }

  // ---- Tab 4: Educational Elliptic Curve Math ----
  async function loadToyEcdh() {
    CurveVisualizer.stopAnimation();
    const aliceD = Number($("edu-alice-d").value) || 17;
    const bobD = Number($("edu-bob-d").value) || 29;
    $("edu-alice-val").textContent = String(aliceD);
    $("edu-bob-val").textContent = String(bobD);

    try {
      const data = await CurveSealAPI.runToyEcdh({
        p: 97,
        a: 2,
        b: 3,
        gx: 0,
        gy: 10,
        alice_private: aliceD,
        bob_private: bobD,
      });
      state.lastToyEcdhData = data;
      CurveVisualizer.draw($("ecc-canvas"), data);

      $("edu-binary-badge").textContent = `d_A = ${aliceD} (bin: ${data.alice.private_binary})`;
      $("edu-ecdh-summary").innerHTML = `
        <strong>Hasil Simulasi ECDH pada E(F<sub>97</sub>):</strong>
        Q<sub>A</sub> = ${aliceD}·G = <code>${data.alice.public_point.label}</code> ·
        Q<sub>B</sub> = ${bobD}·G = <code>${data.bob.public_point.label}</code> ·
        Shared Secret S = <code>${data.shared_secret.alice_computed.label}</code>
        <span class="badge badge-success" style="margin-left:6px;">${data.shared_secret.matches ? "COCOK ✓" : "MISMATCH"}</span><br/>
        <span class="muted" style="font-size:12px;">${escapeHtml(data.shared_secret.explanation)}</span>
      `;

      $("edu-trace-body").innerHTML = data.alice.scalar_mul_steps
        .map((step, idx) => {
          const opsHtml = step.actions
            .map(
              (a) =>
                `<div><span class="badge ${a.type === "DOUBLE" ? "badge-info" : "badge-success"}">${a.type}</span> <code style="font-size:11px;">${escapeHtml(a.formula)}</code></div>`
            )
            .join("");
          return `
            <tr data-trace-idx="${idx}">
              <td class="mono">#${step.step}</td>
              <td class="mono"><strong>${step.bit}</strong></td>
              <td>${opsHtml}</td>
              <td class="mono">${escapeHtml(step.after.label)}</td>
            </tr>`;
        })
        .join("");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function animateDoubleAndAdd() {
    if (!state.lastToyEcdhData) return;
    const btn = $("btn-animate-ecc");
    btn.disabled = true;
    btn.classList.add("is-loading");
    btn.textContent = "Playing...";

    CurveVisualizer.animateTrace(
      $("ecc-canvas"),
      state.lastToyEcdhData,
      (activeIdx) => {
        document.querySelectorAll("#edu-trace-body tr").forEach((tr) => {
          tr.classList.toggle("trace-active", Number(tr.dataset.traceIdx) === activeIdx);
        });
      },
      () => {
        btn.disabled = false;
        btn.classList.remove("is-loading");
        btn.textContent = "▶ Play";
        showToast("Animasi Double-and-Add selesai.", "success");
      }
    );
  }

  // ---- Wire Up Global Events ----
  function initEvents() {
    // Delegated Copy-to-Clipboard handler
    document.addEventListener("click", (e) => {
      const copyBtn = e.target.closest("[data-copy]");
      if (copyBtn) {
        copyText(copyBtn.dataset.copy, copyBtn.dataset.copyLabel || "Nilai");
      }
    });

    $("btn-copy-envelope").addEventListener("click", () => {
      const txt = $("seal-envelope-json").textContent;
      if (txt) copyText(txt, "JSON Envelope");
    });

    $("toggle-reveal-private").addEventListener("change", async (e) => {
      state.revealPrivate = e.target.checked;
      await loadKeys();
      showToast(
        state.revealPrivate
          ? "Mode Inspeksi Demo aktif (skalar privat ditampilkan)."
          : "Skalar privat kembali di-mask.",
        "info"
      );
    });

    $("btn-refresh-keys").addEventListener("click", loadKeys);
    $("btn-seal-envelope").addEventListener("click", handleSeal);
    $("btn-open-envelope").addEventListener("click", handleOpen);

    $("btn-send-to-tamper").addEventListener("click", () => {
      document.querySelector('.tab-btn[data-tab="security"]').click();
      executeInteractiveTamper("reset");
    });

    $("btn-run-security").addEventListener("click", runSecuritySuite);
    $("btn-export-sec-json").addEventListener("click", () =>
      CurveSealAPI.exportSecurity(state.suite, "json")
        .then(() => showToast("Laporan keamanan JSON diunduh.", "success"))
        .catch((e) => showToast(e.message, "error"))
    );
    $("btn-export-sec-csv").addEventListener("click", () =>
      CurveSealAPI.exportSecurity(state.suite, "csv")
        .then(() => showToast("Laporan keamanan CSV diunduh.", "success"))
        .catch((e) => showToast(e.message, "error"))
    );

    document.querySelectorAll("[data-tamper-action]").forEach((btn) => {
      btn.addEventListener("click", () =>
        executeInteractiveTamper(btn.dataset.tamperAction, btn)
      );
    });
    $("btn-tamper-reset").addEventListener("click", () =>
      executeInteractiveTamper("reset", null)
    );

    $("btn-run-benchmark").addEventListener("click", runBenchmark);
    $("btn-export-bench-json").addEventListener("click", () =>
      CurveSealAPI.exportBenchmark(getBenchmarkConfig(), "json")
        .then(() => showToast("Hasil benchmark JSON diunduh.", "success"))
        .catch((e) => showToast(e.message, "error"))
    );
    $("btn-export-bench-csv").addEventListener("click", () =>
      CurveSealAPI.exportBenchmark(getBenchmarkConfig(), "csv")
        .then(() => showToast("Hasil benchmark CSV diunduh.", "success"))
        .catch((e) => showToast(e.message, "error"))
    );

    $("edu-alice-d").addEventListener("input", () => {
      $("edu-alice-val").textContent = $("edu-alice-d").value;
    });
    $("edu-bob-d").addEventListener("input", () => {
      $("edu-bob-val").textContent = $("edu-bob-d").value;
    });
    $("edu-alice-d").addEventListener("change", loadToyEcdh);
    $("edu-bob-d").addEventListener("change", loadToyEcdh);
    $("btn-animate-ecc").addEventListener("click", animateDoubleAndAdd);
  }

  async function bootstrap() {
    initTheme();
    initTabs();
    initSuiteSwitcher();
    initPayloadControls();
    initEvents();
    await loadSystemInfo();
    await loadKeys();
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();
