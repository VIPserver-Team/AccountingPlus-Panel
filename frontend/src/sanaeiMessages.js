import { say } from './manage'
const messages={
  selection_changed:'اعضای گروه تغییر کرده‌اند؛ پیش‌نمایش را دوباره دریافت کنید.',
  panel_disabled:'این پنل غیرفعال است؛ پروکسی تازه‌ای ساخته نشد.',
  sanaei_separate_domain_required:'برای سنایی دامنه‌ای جدا از پنل حسابداری وارد کنید.',
  sanaei_loopback_required:'این عملیات فقط برای پنل نصب‌شده روی سرور ثبت‌شده است.',
  sanaei_browser_login_unreachable:'دسترسی HTTPS دامنه، گواهی و پورت 443 را بررسی کنید.',
  access_port_busy:'پورت 80 یا 443 در اختیار سرویس دیگری است؛ سرویس فعلی تغییر نکرد.',
  access_domain_in_use:'این دامنه قبلاً برای سرویس دیگری تنظیم شده است.',
  access_file_unowned:'تنظیم موجود متعلق به این پنل نیست؛ بازنویسی نشد.',
  access_reload_failed:'تنظیم HTTPS تأیید نشد؛ تنظیم قبلی بازگردانده شد.',
  sanaei_access_failed:'تنظیم دسترسی HTTPS انجام نشد؛ اتصال و گواهی را بررسی کنید.',
  sanaei_already_registered:'سنایی این سرور ثبت شده است؛ از ویرایش یا تنظیم دامنه استفاده کنید.',
  sanaei_target_invalid:'مشتری یا گروه و پروتکل‌ها را دوباره انتخاب کنید.',
  customer_not_eligible:'مشتری برای این سرویس مجاز یا فعال نیست.',
  already_provisioned:'سرویس از قبل ساخته شده است.',
  group_egress_not_on_panel:'تونل گروه روی این پنل قرار ندارد.',
  sanaei_job_failed:'عملیات متوقف شد؛ موارد باقی‌مانده قابل تلاش دوباره هستند.',
  sanaei_customer_failed:'عملیات این مشتری ناموفق بود.',
  idempotency_conflict:'این درخواست قبلاً با انتخاب دیگری ثبت شده است.',
  api_restarted:'سرور برنامه راه‌اندازی مجدد شد؛ فقط موارد باقی‌مانده را ادامه دهید.',
}
export function sanaeiMessage(exc){return messages[String(exc?.message||exc)]||say(exc)}
export function sanaeiStep(step){const names={start:'شروع نصب',probe:'بررسی سرور',install:'نصب سنایی',configure:'تنظیم پنل',restart:'راه‌اندازی پنل',ready:'بررسی ورود',register:'ثبت پنل',connect:'بررسی اتصال',panel:'آماده‌سازی پنل',domain:'تنظیم دامنه',dns:'بررسی DNS',cert_preflight:'بررسی گواهی',cert_install:'آماده‌سازی گواهی',cert_probe:'بررسی صدور گواهی',cert_issue:'صدور گواهی',cert_renewal:'بررسی تمدید گواهی',cert_verify:'تأیید گواهی',inbounds:'آماده‌سازی پروتکل‌ها',routes:'بررسی خروجی',verify:'بررسی نهایی',panel_https:'تنظیم دسترسی HTTPS',panel_browser:'بررسی صفحهٔ ورود'};return names[step]||(step.startsWith('inbound:')?'آماده‌سازی '+step.split(':')[1].toUpperCase():'بررسی مرحلهٔ نصب')}
