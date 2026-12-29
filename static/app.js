/* PhishGuard is intentionally dependency-free and makes no external requests.
   This file only: (1) handles the empty simulation submit, (2) fills preset
   example messages on the dashboard, (3) shows a character count, and
   (4) asks for confirmation before releasing a quarantined message.
   It never reads the simulation login inputs — by design. */
document.addEventListener("DOMContentLoaded", () => {
  /* ---- 1) Simulation login: empty POST only, no FormData, no inputs ---- */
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

  /* ---- 2) Dashboard example chips: fill the textarea with a preset text ----
     Example texts are inert display strings in this local file only; they are
     never fetched. Domains are fictional (.example/.test). */
  const EXAMPLES = {
    "phishing-en":
      "From: security@university.example.evil.test\n" +
      "Subject: Urgent action required\n" +
      "Dear customer, your account will be locked today. Enter your password at https://login.evil.test/verify within 24 hours.",
    "phishing-fa":
      "از: security@university.example.evil.test\n" +
      "موضوع: اقدام فوری لازم است\n" +
      "حساب شما تا ۲۴ ساعت دیگر مسدود می‌شود. لطفاً رمز عبور خود را وارد کنید: https://login.evil.test/verify",
    "legit-urgent":
      "From: library@university.example\n" +
      "Subject: Urgent: library books are due today\n" +
      "Please return your books today so other students can use them.",
    "password-guidance":
      "From: support@university.example\n" +
      "Subject: Password safety reminder\n" +
      "Never share your password with anyone. Our team will never ask for your password by email.",
  };

  const textarea = document.getElementById("pasted-message");
  const counter = document.getElementById("message-count");
  const updateCount = () => {
    if (textarea && counter) {
      const n = textarea.value.trim().length;
      counter.textContent = n ? `${n.toLocaleString("fa-IR")} نویسه` : "";
    }
  };
  if (textarea) {
    textarea.addEventListener("input", updateCount);
    updateCount();
  }

  document.querySelectorAll("[data-example]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const text = EXAMPLES[chip.dataset.example];
      if (!textarea || !text) return;
      textarea.value = text;
      updateCount();
      textarea.focus();
    });
  });

  /* ---- 3) Confirm before releasing a quarantined message ---- */
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm(form.dataset.confirm)) {
        event.preventDefault();
      }
    });
  });
});
