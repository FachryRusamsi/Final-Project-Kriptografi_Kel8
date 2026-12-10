/**
 * Klien REST API untuk CurveSeal ECC Workbench.
 */
const CurveSealAPI = (() => {
  const BASE = "/api/v1";

  async function requestJson(path, options = {}) {
    const res = await fetch(`${BASE}${path}`, {
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.detail || `Permintaan gagal (HTTP ${res.status})`);
    }
    return data;
  }

  async function downloadPost(path, payload, fallbackFilename) {
    const res = await fetch(`${BASE}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Ekspor gagal (HTTP ${res.status})`);
    }
    const blob = await res.blob();
    const disp = res.headers.get("Content-Disposition") || "";
    const match = disp.match(/filename="([^"]+)"/);
    const filename = match ? match[1] : fallbackFilename;

    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  return {
    getSystemInfo: () => requestJson("/system/info"),
    listKeys: (suite, revealPrivate = false) =>
      requestJson(
        `/keys?suite=${encodeURIComponent(suite)}&reveal_private=${revealPrivate}`
      ),
    rotateKey: (suite, identityId, revealPrivate = false) =>
      requestJson("/keys/rotate", {
        method: "POST",
        body: JSON.stringify({
          suite,
          identity_id: identityId,
          reveal_private: revealPrivate,
        }),
      }),
    sealMessage: (payload) =>
      requestJson("/envelope/seal", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    sealFile: async ({ suite, senderId, recipientId, file, revealSecrets }) => {
      const form = new FormData();
      form.append("suite", suite);
      form.append("sender_id", senderId);
      form.append("recipient_id", recipientId);
      form.append("reveal_ephemeral_secrets", String(revealSecrets));
      form.append("file", file);

      const res = await fetch(`${BASE}/envelope/seal-file`, {
        method: "POST",
        body: form,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || `Enkripsi file gagal (HTTP ${res.status})`);
      }
      return data;
    },
    openEnvelope: (payload) =>
      requestJson("/envelope/open", {
        method: "POST",
        body: JSON.stringify(payload),
      }),
    runSecuritySuite: (suite) =>
      requestJson("/security/run", {
        method: "POST",
        body: JSON.stringify({ suite }),
      }),
    exportSecurity: (suite, format) =>
      downloadPost(
        "/security/export",
        { suite, export_format: format },
        `curveseal_security.${format}`
      ),
    runBenchmark: (config) =>
      requestJson("/benchmark/run", {
        method: "POST",
        body: JSON.stringify(config),
      }),
    exportBenchmark: (config, format) =>
      downloadPost(
        "/benchmark/export",
        { ...config, export_format: format },
        `curveseal_benchmark.${format}`
      ),
    runToyEcdh: (params) =>
      requestJson("/education/toy-ecdh", {
        method: "POST",
        body: JSON.stringify(params),
      }),
  };
})();
