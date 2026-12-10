/**
 * Pengendali antarmuka utama CurveSeal ECC Workbench.
 */
(() => {
  const state = {
    suite: "P-256",
    revealPrivate: false,
    payloadMode: "text",
    systemInfo: null,
    lastSealResponse: null,
    originalEnvelope: null,
    tamperEnvelope: null,
  };

  // ---- Helpers ----
  const $ = (id) => document.getElementById(id);

  function showStatus(msg, type = "info") {
    const el = $("status-banner");
    el.textContent = msg;
    el.className = `status-banner ${type}`;
    el.classList.remove("hidden");
    clearTimeout(showStatus._timer);
    showStatus._timer = setTimeout(() => el.classList.add("hidden"), 5000);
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

  function flipBase64Bit(b64, byteIndex = 0, mask = 0x01) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length || 1);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    bytes[byteIndex % bytes.length] ^= mask;
    let out = "";
    for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
    return btoa(out);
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

  // ---- Suite Switcher & System Info ----
  async function loadSystemInfo() {
    try {
      const info = await CurveSealAPI.getSystemInfo();
      state.systemInfo = info;
      renderSuiteSpecs();
      renderNistTable();
    } catch (err) {
      showStatus(`Gagal memuat info sistem: ${err.message}`, "error");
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
      ...Object.entries(spec.parameters).map(([k, v]) => [`Param ${k}`, v]),
    ];

    $("spec-params-grid").innerHTML = rows
      .map(
        ([k, v]) => `
        <div class="kv-item">
          <span class="kv-k">${escapeHtml(k)}</span>
          <span class="kv-v">${escapeHtml(v)}</span>
        </div>`
      )
      .join("");
  }

  function renderNistTable() {
    if (!state.systemInfo) return;
    const body = $("nist-comparison-body");
    body.innerHTML = state.systemInfo.ecc_vs_rsa_table
      .map(
        (r) => `
        <tr ${r.security_bits === 128 ? 'style="background:#eaf2fb;font-weight:600;"' : ""}>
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
      showStatus(`Gagal memuat kunci: ${err.message}`, "error");
    }
  }

  function renderKeysGrid(identities) {
    const grid = $("keys-grid");
    grid.innerHTML = identities
      .map((ident) => {
        const kex = ident.key_exchange;
        const sig = ident.signing;
        const pubDisplay =
          state.suite === "P-256"
            ? `x: ${truncateMiddle(kex.public_point.x, 14, 10)}\ny: ${truncateMiddle(kex.public_point.y, 14, 10)}`
            : `raw: ${truncateMiddle(kex.public_point.raw_hex, 18, 12)} (32 B)`;

        const secretClass = kex.private_revealed ? "secret-revealed" : "";
        const roleClass = ident.role === "attacker" ? "role-attacker" : "";

        return `
          <div class="key-card ${roleClass}">
            <div class="key-card-head">
              <div>
                <div class="key-card-title">${escapeHtml(ident.display_name)}</div>
                <span class="muted">${escapeHtml(kex.algorithm)} · ${escapeHtml(sig.algorithm)}</span>
              </div>
              <button class="btn btn-secondary btn-sm btn-rotate-key" data-id="${escapeHtml(ident.identity_id)}">Rotasi</button>
            </div>
            <div class="key-field">
              <span class="key-field-label">Public Point / Key (KEX)</span>
              <div class="key-field-val" style="white-space:pre-wrap;">${escapeHtml(pubDisplay)}</div>
            </div>
            <div class="key-field">
              <span class="key-field-label">Signing Public Fingerprint (SHA-256)</span>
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
          showStatus(res.message, "success");
          await loadKeys();
        } catch (err) {
          showStatus(err.message, "error");
        }
      });
    });
  }

  // ---- Step B: Seal Payload ----
  function initPayloadModeToggle() {
    document.querySelectorAll(".mode-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.payloadMode = btn.dataset.payloadMode;
        document.querySelectorAll(".mode-btn").forEach((b) => b.classList.toggle("active", b === btn));
        $("payload-text-panel").classList.toggle("hidden", state.payloadMode !== "text");
        $("payload-file-panel").classList.toggle("hidden", state.payloadMode !== "file");
      });
    });
  }

  async function handleSeal() {
    const senderId = $("seal-sender").value;
    const recipientId = $("seal-recipient").value;

    const btn = $("btn-seal-envelope");
    btn.disabled = true;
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
        const fileInput = $("seal-file-input");
        const file = fileInput.files && fileInput.files[0];
        if (!file) throw new Error("Silakan pilih file terlebih dahulu.");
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
      state.tamperEnvelope = JSON.parse(JSON.stringify(result.envelope));

      renderSealResult(result);

      // Sinkronkan ke Langkah C (Penerima)
      $("open-verify-sender").value = senderId;
      $("open-decrypt-recipient").value = recipientId;
      $("open-envelope-textarea").value = JSON.stringify(result.envelope, null, 2);
      $("btn-open-envelope").disabled = false;
      $("btn-send-to-tamper").disabled = false;
      $("open-status-badge").className = "badge badge-info";
      $("open-status-badge").textContent = "Envelope Siap Diverifikasi";
      $("open-result-box").classList.add("hidden");

      showStatus(
        `Envelope berhasil dienkripsi & ditandatangani (${state.suite}) dalam ${result.timings_ms.total} ms.`,
        "success"
      );
    } catch (err) {
      showStatus(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Enkripsi & Tanda Tangani (Seal)";
    }
  }

  function renderSealResult(res) {
    const ins = res.inspection;
    const t = res.timings_ms;
    const ephPub =
      state.suite === "P-256"
        ? `x=${truncateMiddle(ins.ephemeral_public_key.x, 14, 10)}, y=${truncateMiddle(ins.ephemeral_public_key.y, 14, 10)}`
        : ins.ephemeral_public_key.raw_hex;

    const rows = [
      ["Ephemeral PubKey Q_e", ephPub],
      ["ECDH Shared Secret", ins.shared_secret_preview],
      ["SHA-256(Shared Secret)", ins.shared_secret_sha256],
      ["Derived AES-256 Key", ins.derived_aes_key_preview],
      ["AES-GCM Nonce (96-bit)", ins.nonce_hex],
      ["AES-GCM Auth Tag (128-bit)", ins.auth_tag_hex],
      ["Ciphertext Preview", `${ins.ciphertext_hex_preview} (${ins.ciphertext_bytes} B)`],
      ["Signature (${res.envelope.signature.algorithm})", `${truncateMiddle(ins.signature_hex, 24, 18)} (${ins.signature_bytes} B)`],
      [
        "Rincian Waktu (ms)",
        `Ephemeral ${t.ephemeral_keygen} · ECDH ${t.ecdh_exchange} · HKDF ${t.hkdf_derive} · AES-GCM ${t.aes_gcm_encrypt} · Sign ${t.digital_sign}`,
      ],
    ];

    $("seal-total-time").textContent = `Total ${t.total} ms`;
    $("seal-inspection-grid").innerHTML = rows
      .map(
        ([k, v]) => `
        <div class="kv-item">
          <span class="kv-k">${escapeHtml(k)}</span>
          <span class="kv-v">${escapeHtml(v)}</span>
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
      showStatus("Format JSON envelope tidak valid.", "error");
      return;
    }

    const btn = $("btn-open-envelope");
    btn.disabled = true;
    btn.textContent = "Memverifikasi...";

    try {
      const res = await CurveSealAPI.openEnvelope({
        envelope,
        sender_verify_id: $("open-verify-sender").value,
        recipient_decrypt_id: $("open-decrypt-recipient").value,
        reveal_ephemeral_secrets: state.revealPrivate,
        continue_on_signature_failure: false,
      });
      renderOpenResult(res);
    } catch (err) {
      showStatus(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Verifikasi Signature & Dekripsi (Open)";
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
        ${st.signature_verified ? "VALID (Autentik)" : "GAGAL / TIDAK VALID"}
      </div>
      <div class="stage-item ${st.ecdh_completed ? "ok" : ""}">
        <strong>2. ECDH &amp; HKDF</strong><br/>
        ${st.ecdh_completed ? "Shared Secret Dihitung" : "Dihentikan (Fail-Fast)"}
      </div>
      <div class="stage-item ${st.gcm_authenticated ? "ok" : st.ecdh_completed ? "fail" : ""}">
        <strong>3. AES-256-GCM Tag</strong><br/>
        ${st.gcm_authenticated ? "VALID & Didekripsi" : st.ecdh_completed ? "INVALID TAG" : "Tidak Dijalankan"}
      </div>
    `;

    // Bandingkan digest Shared Secret Alice vs Bob jika tersedia
    const matchBox = $("open-shared-match");
    const senderSecretHash = state.lastSealResponse?.inspection?.shared_secret_sha256;
    const recipSecretHash = res.inspection?.shared_secret_sha256;
    if (senderSecretHash && recipSecretHash) {
      const equal = senderSecretHash === recipSecretHash;
      matchBox.classList.remove("hidden");
      matchBox.innerHTML = equal
        ? `<strong>Bukti Kesamaan ECDH:</strong> SHA-256(S<sub>Pengirim</sub>) == SHA-256(S<sub>Penerima</sub>) = <code>${escapeHtml(recipSecretHash.slice(0, 28))}…</code>`
        : `<strong>Peringatan ECDH Mismatch:</strong> Shared secret penerima berbeda dengan pengirim (kunci privat penerima tidak cocok).`;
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
          <div style="margin-top:8px;">
            <button id="btn-download-decrypted-file" class="btn btn-primary btn-sm">Unduh File Terdekripsi</button>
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
    } else {
      ptBox.classList.add("hidden");
      failBox.classList.remove("hidden");
      failBox.innerHTML = `<strong>Verifikasi Ditolak pada Lapisan ${escapeHtml(st.failure_layer)}:</strong><br/>${escapeHtml(st.failure_reason)}`;
    }

    $("open-result-box").classList.remove("hidden");
  }

  // ---- Tab 2: Security Simulation & Tamper Lab ----
  async function runSecuritySuite() {
    const btn = $("btn-run-security");
    btn.disabled = true;
    btn.textContent = "Menjalankan Simulasi...";
    try {
      const report = await CurveSealAPI.runSecuritySuite(state.suite);
      renderSecurityReport(report);
      showStatus(
        `Simulasi keamanan selesai: ${report.passed_cases}/${report.total_cases} skenario sesuai ekspektasi.`,
        "success"
      );
    } catch (err) {
      showStatus(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Jalankan 7 Uji Keamanan";
    }
  }

  function renderSecurityReport(report) {
    const strip = $("security-summary-strip");
    strip.classList.remove("hidden");
    strip.innerHTML = `
      <span>Suite: ${escapeHtml(report.suite)}</span>
      <span>Skenario Lulus: ${report.passed_cases} / ${report.total_cases}</span>
      <span>Status Keseluruhan: ${report.all_passed ? "100% PASS (TERLINDUNGI)" : "ADA KEGAGALAN"}</span>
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
    state.tamperEnvelope = JSON.parse(JSON.stringify(sealed.envelope));
  }

  async function executeInteractiveTamper(action) {
    try {
      await ensureTamperEnvelope();
      const env = JSON.parse(JSON.stringify(state.originalEnvelope));
      let verifyId = env.header.sender_id;
      let decryptId = env.header.recipient_id;
      let desc = "";

      if (action === "flip-ct") {
        env.crypto.ciphertext_b64 = flipBase64Bit(env.crypto.ciphertext_b64, 0, 0x01);
        desc = "Membalik 1 bit pada byte pertama Ciphertext (bit-flip attack).";
      } else if (action === "flip-tag") {
        env.crypto.auth_tag_b64 = flipBase64Bit(env.crypto.auth_tag_b64, 2, 0x80);
        desc = "Mengubah 1 bit pada AES-256-GCM Authentication Tag.";
      } else if (action === "tamper-aad") {
        env.header.filename = "dokumen_palsu_diubah_penyerang.txt";
        desc = "Mengubah metadata header (filename) yang terikat ke AAD & transcript tanda tangan.";
      } else if (action === "forge-sig") {
        env.signature.value_b64 = flipBase64Bit(env.signature.value_b64, 8, 0x10);
        desc = "Memodifikasi 1 bit pada nilai tanda tangan digital ECDSA/Ed25519.";
      } else if (action === "wrong-pub") {
        verifyId = "eve";
        desc = "Memverifikasi tanda tangan Alice menggunakan kunci publik Eve (impersonation).";
      } else if (action === "wrong-priv") {
        decryptId = "eve";
        desc = "Mencoba mendekripsi envelope milik Bob menggunakan kunci privat Eve.";
      } else if (action === "reset") {
        desc = "Envelope dikembalikan ke kondisi asli tanpa modifikasi.";
      }

      const res = await CurveSealAPI.openEnvelope({
        envelope: env,
        sender_verify_id: verifyId,
        recipient_decrypt_id: decryptId,
        continue_on_signature_failure: true,
      });

      const st = res.stages;
      const box = $("tamper-live-result");
      box.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;">
          <strong>Aksi: ${escapeHtml(desc)}</strong>
          <span class="badge ${res.verified ? "badge-success" : "badge-danger"}">
            ${res.verified ? "VALID & DIDEKRIPSI" : `SERANGAN TERDETEKSI (${escapeHtml(st.failure_layer)})`}
          </span>
        </div>
        <div class="stage-list">
          <div class="stage-item ${st.signature_verified ? "ok" : "fail"}">
            <strong>Lapisan Signature:</strong> ${st.signature_verified ? "VALID" : "GAGAL (TERDETEKSI)"}
          </div>
          <div class="stage-item ${st.gcm_authenticated ? "ok" : "fail"}">
            <strong>Lapisan AES-GCM Tag/AAD:</strong> ${st.gcm_authenticated ? "VALID" : "INVALID TAG (TERDETEKSI)"}
          </div>
          <div class="stage-item">
            <strong>Waktu Verifikasi:</strong> <span class="mono">${res.timings_ms.total} ms</span>
          </div>
        </div>
        <p class="muted">${escapeHtml(st.failure_reason || "Envelope autentik: tanda tangan valid dan plaintext berhasil dipulihkan utuh.")}</p>
      `;
    } catch (err) {
      showStatus(err.message, "error");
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
    btn.textContent = "Mengukur Performa...";
    try {
      const cfg = getBenchmarkConfig();
      const report = await CurveSealAPI.runBenchmark(cfg);
      renderBenchmark(report);
      showStatus(`Benchmark selesai (${cfg.iterations} iterasi ECC, payload ${cfg.payload_bytes} B).`, "success");
    } catch (err) {
      showStatus(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Jalankan Benchmark";
    }
  }

  function renderBarChart(containerId, items) {
    const el = $(containerId);
    const maxVal = Math.max(...items.map((i) => i.mean_ms), 0.01);
    el.innerHTML = items
      .map((item) => {
        // Gunakan skala akar kuadrat ringan bila rentang ekstrem (RSA KeyGen vs ECC) agar ECC tetap terlihat jelas
        const ratio = Math.max(2, Math.round((Math.sqrt(item.mean_ms) / Math.sqrt(maxVal)) * 100));
        const colorCls =
          item.family === "P-256"
            ? "ecc-p256"
            : item.family === "CURVE25519"
            ? "ecc-25519"
            : "rsa";
        return `
          <div class="bar-row">
            <span class="bar-label" title="${escapeHtml(item.operation)}">${escapeHtml(item.family)} · ${escapeHtml(item.operation_code)}</span>
            <div class="bar-track"><div class="bar-fill ${colorCls}" style="width:${ratio}%"></div></div>
            <span class="bar-val">${item.mean_ms.toFixed(3)} ms</span>
          </div>`;
      })
      .join("");
  }

  function renderBenchmark(report) {
    $("bench-charts-grid").classList.remove("hidden");
    $("bench-sizes-section").classList.remove("hidden");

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
      CurveVisualizer.draw($("ecc-canvas"), data);

      $("edu-ecdh-summary").innerHTML = `
        <strong>Hasil Simulasi ECDH pada E(F<sub>97</sub>):</strong>
        Q<sub>A</sub> = ${aliceD}·G = <code>${data.alice.public_point.label}</code> ·
        Q<sub>B</sub> = ${bobD}·G = <code>${data.bob.public_point.label}</code> ·
        Shared Secret S = <code>${data.shared_secret.alice_computed.label}</code>
        (${data.shared_secret.matches ? "COCOK ✓" : "TIDAK COCOK"})<br/>
        <span style="font-size:12px;">${escapeHtml(data.shared_secret.explanation)}</span>
      `;

      $("edu-trace-body").innerHTML = data.alice.scalar_mul_steps
        .map((step) => {
          const opsHtml = step.actions
            .map(
              (a) =>
                `<div><span class="badge ${a.type === "DOUBLE" ? "badge-info" : "badge-success"}">${a.type}</span> <code style="font-size:11px;">${escapeHtml(a.formula)}</code></div>`
            )
            .join("");
          return `
            <tr>
              <td class="mono">#${step.step}</td>
              <td class="mono"><strong>${step.bit}</strong></td>
              <td>${opsHtml}</td>
              <td class="mono">${escapeHtml(step.after.label)}</td>
            </tr>`;
        })
        .join("");
    } catch (err) {
      showStatus(err.message, "error");
    }
  }

  // ---- Wire Up Event Listeners ----
  function initEvents() {
    $("global-suite-select").addEventListener("change", async (e) => {
      state.suite = e.target.value;
      renderSuiteSpecs();
      await loadKeys();
      showStatus(`Berpindah ke suite kurva ${state.suite}.`, "info");
    });

    $("toggle-reveal-private").addEventListener("change", async (e) => {
      state.revealPrivate = e.target.checked;
      await loadKeys();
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
      CurveSealAPI.exportSecurity(state.suite, "json").catch((e) => showStatus(e.message, "error"))
    );
    $("btn-export-sec-csv").addEventListener("click", () =>
      CurveSealAPI.exportSecurity(state.suite, "csv").catch((e) => showStatus(e.message, "error"))
    );

    document.querySelectorAll("[data-tamper-action]").forEach((btn) => {
      btn.addEventListener("click", () => executeInteractiveTamper(btn.dataset.tamperAction));
    });
    $("btn-tamper-reset").addEventListener("click", () => executeInteractiveTamper("reset"));

    $("btn-run-benchmark").addEventListener("click", runBenchmark);
    $("btn-export-bench-json").addEventListener("click", () =>
      CurveSealAPI.exportBenchmark(getBenchmarkConfig(), "json").catch((e) => showStatus(e.message, "error"))
    );
    $("btn-export-bench-csv").addEventListener("click", () =>
      CurveSealAPI.exportBenchmark(getBenchmarkConfig(), "csv").catch((e) => showStatus(e.message, "error"))
    );

    $("edu-alice-d").addEventListener("input", () => {
      $("edu-alice-val").textContent = $("edu-alice-d").value;
    });
    $("edu-bob-d").addEventListener("input", () => {
      $("edu-bob-val").textContent = $("edu-bob-d").value;
    });
    $("edu-alice-d").addEventListener("change", loadToyEcdh);
    $("edu-bob-d").addEventListener("change", loadToyEcdh);
    $("btn-run-toy-ecdh").addEventListener("click", loadToyEcdh);
  }

  async function bootstrap() {
    initTabs();
    initPayloadModeToggle();
    initEvents();
    await loadSystemInfo();
    await loadKeys();
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();
