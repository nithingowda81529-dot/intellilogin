// Measures average gap between keystrokes in the password box (typing rhythm). Only the number is sent.
(function () {
  const pw = document.getElementById("pw"), out = document.getElementById("typing");
  if (!pw || !out) return;
  let k = [];
  pw.addEventListener("keydown", () => k.push(performance.now()));
  pw.addEventListener("input", () => { if (!pw.value) k = []; });
  pw.form.addEventListener("submit", () => {
    const g = [];
    for (let i = 1; i < k.length; i++) { const d = k[i] - k[i - 1]; if (d < 1500) g.push(d); }
    if (g.length >= 4) out.value = g.reduce((a, b) => a + b) / g.length;
  });
})();
