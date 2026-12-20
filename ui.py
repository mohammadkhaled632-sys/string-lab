from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from security import CSRF_COOKIE, CSRF_TTL, TOKEN, csrf_value, set_cookie, token

BASE = Path(__file__).resolve().parent
templates = Environment(loader=FileSystemLoader(BASE / "templates"), autoescape=select_autoescape())

MESSAGES = {
    "login": ("Sign in", "تسجيل الدخول"),
    "register": ("Create account", "إنشاء حساب"),
    "forgot": ("Forgot password?", "نسيت كلمة المرور؟"),
    "reset": ("Reset password", "إعادة تعيين كلمة المرور"),
    "profile": ("My profile", "ملفي الشخصي"),
    "admin": ("Admin dashboard", "لوحة الإدارة"),
    "name": ("Full name", "الاسم الكامل"),
    "email": ("Email address", "البريد الإلكتروني"),
    "password": ("Password", "كلمة المرور"),
    "confirmation": ("Confirm password", "تأكيد كلمة المرور"),
    "password_hint": ("Use 12 to 128 characters.", "استخدم من 12 إلى 128 حرفًا."),
    "send": ("Send reset link", "أرسل رابط إعادة التعيين"),
    "logout": ("Sign out", "تسجيل الخروج"),
    "training": ("Back to training", "العودة إلى التدريب"),
    "role": ("Role", "الدور"),
    "student": ("Student", "طالب"),
    "admin_role": ("Admin", "مسؤول"),
    "students": ("Student accounts", "حسابات الطلاب"),
    "admins": ("Admin accounts", "حسابات المسؤولين"),
    "credentials": ("Email or password is incorrect.", "البريد الإلكتروني أو كلمة المرور غير صحيحة."),
    "invalid": ("Check your name, email, and matching passwords.", "تحقق من الاسم والبريد الإلكتروني وتطابق كلمتي المرور."),
    "register_failed": ("Could not create the account. Try signing in or resetting your password.", "تعذّر إنشاء الحساب. جرّب تسجيل الدخول أو إعادة تعيين كلمة المرور."),
    "limited": ("Too many attempts. Try again later.", "عدد المحاولات كبير. حاول مرة أخرى لاحقًا."),
    "reset_invalid": ("Check your reset link and matching passwords. Request a new link if needed.", "تحقق من الرابط وتطابق كلمتي المرور. اطلب رابطًا جديدًا عند الحاجة."),
    "sent": ("If an account exists, we’ll send a reset link.", "إذا كان الحساب موجودًا، سنرسل رابط إعادة التعيين."),
    "changed": ("Password updated. Sign in with your new password.", "تم تحديث كلمة المرور. سجّل الدخول بكلمة المرور الجديدة."),
}


def selected_language(request):
    form = getattr(request.state, "form", {})
    user = getattr(request.state, "user", None)
    for language in (form.get("lang"), request.query_params.get("lang"),
                     user.language if user else None, request.cookies.get("stinglab_lang")):
        if language in {"ar", "en"}:
            return language
    return "ar"


def page(request, view, status=200, message=None, values=None, counts=None):
    from fastapi.responses import HTMLResponse
    language = selected_language(request)
    labels = {key: pair[language == "ar"] for key, pair in MESSAGES.items()}
  rendered = HTMLResponse(status_code=status)
    csrf = csrf_value(request, rendered)
    set_cookie(rendered, "stringlab_lang", language, 31536000)
    html = templates.get_template("account.html").render(
        view=view,
        lang=language,
        t=labels,
        csrf=csrf,
        message=labels.get(message),
        values=values or {},
        user=getattr(request.state, "user", None),
        counts=counts or {},
    )
    rendered.body = html.encode("utf-8")
    rendered.headers["content-length"] = str(len(rendered.body))
    return rendered
