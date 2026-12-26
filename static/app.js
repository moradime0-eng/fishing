/* PhishGuard is intentionally dependency-free and makes no external requests. */
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("form[data-simulation-form]").forEach((form) => {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const button = form.querySelector("button[type='submit']");
      const status = document.getElementById("simulation-status");
      if (button) button.disabled = true;
      if (status) {
        status.textContent = "در حال ثبت رویداد شبیه‌سازی…";
        status.className = "simulation-status";
      }
      try {
        // No FormData, no input references, and no body: only an empty POST.
        const response = await fetch(form.action, {
          method: "POST",
          headers: { "X-PhishGuard-Simulation": "empty-submit" },
          cache: "no-store",
        });
        if (!response.ok) throw new Error("Simulation endpoint failed");
        const result = await response.json();
        if (status) {
          status.textContent = result.message;
          status.className = "simulation-status simulation-status-success";
        }
      } catch (_error) {
        if (status) {
          status.textContent = "ثبت رویداد انجام نشد؛ نسخه بدون JavaScript نیز فرم خالی را ارسال می‌کند.";
          status.className = "simulation-status simulation-status-error";
        }
      } finally {
        if (button) button.disabled = false;
      }
    });
  });
});
