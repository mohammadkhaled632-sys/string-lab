"use strict";

async function trainingAccount() {
  const contextResponse = await fetch("/api/context");
  if (contextResponse.status === 401) {
    location.assign("/auth/login");
    throw new Error("Sign in required");
  }
  if (!contextResponse.ok) throw new Error("Could not load your account");
  const context = await contextResponse.json();
  const labels = context.language === "ar" ? {
    profile: "ملفي الشخصي", admin: "لوحة الإدارة", logout: "تسجيل الخروج",
    error: "تعذّر حفظ البيانات أو تحميلها. حاول مرة أخرى.",
    chat: "سجل مساعد التوعية", flags: "مؤشرات",
  } : {
    profile: "My profile", admin: "Admin dashboard", logout: "Sign out",
    error: "Could not save or load your records. Try again.",
    chat: "Assistant history", flags: "flags",
  };
  document.getElementById("profile-link").textContent = labels.profile;
  const adminLink = document.getElementById("admin-link");
  adminLink.textContent = labels.admin;
  adminLink.hidden = !context.admin;
  document.getElementById("training-csrf").value = context.csrf;
  document.getElementById("training-lang").value = context.language;
  document.getElementById("training-logout").textContent = labels.logout;

  async function request(path, method = "GET", data) {
    const response = await fetch(path, {
      method,
      headers: {"Content-Type": "application/json", "X-CSRF-Token": context.csrf},
      body: data === undefined && method === "DELETE" ? "{}" : JSON.stringify(data),
    });
    if (response.status === 401) location.assign("/auth/login");
    if (!response.ok) throw new Error(labels.error);
    return response.json();
  }

  return {request, labels, language: context.language};
}
