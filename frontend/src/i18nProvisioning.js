// Text for automatic provisioning progress, the confirmed group-wide provisioning job and the Customer Edit last-sync column (Owner directive 2026-11-21).
// [English, Persian] pairs merged into the main table by i18n.js.
const D = {
  pp_title: ["Provisioning progress", "پیشرفت آماده‌سازی"], pp_refresh: ["Refresh", "به‌روزرسانی"],
  pp_customers: ["{n} customers", "{n} مشتری"], pp_inactive: ["{n} inactive are not provisioned", "{n} غیرفعال آماده‌سازی نمی‌شوند"],
  pp_nothing: ["None of these customers is entitled to Proxy or WireGuard: there is nothing to provision.", "هیچ‌یک از این مشتریان به پروکسی یا WireGuard مجاز نیست: چیزی برای آماده‌سازی نیست."],
  pp_verified: ["Verified", "تأییدشده"], pp_waiting: ["Waiting", "در انتظار"], pp_provisioning: ["Provisioning", "در حال ساخت"], pp_partial: ["Partly provisioned", "بخشی ساخته شد"],
  pp_failed: ["Failed", "ناموفق"], pp_backend_unavailable: ["Backend unavailable", "بک‌اند در دسترس نیست"], pp_not_started: ["Not started", "شروع‌نشده"],
  pp_engines: ["Proxy engines (verified / not)", "موتورهای پروکسی (تأییدشده / نه)"],
  pp_running: ["Working in the background. This page refreshes by itself.", "در حال انجام در پس‌زمینه. این صفحه خودکار به‌روز می‌شود."],
  pp_attention: ["Finished. {n} services need attention: see the reasons below.", "پایان یافت. {n} سرویس نیاز به بررسی دارد: دلیل‌ها را در زیر ببینید."],
  pp_allDone: ["Finished. Every entitled service was read back from its backend.", "پایان یافت. همهٔ سرویس‌های مجاز از بک‌اند خوانده و تأیید شدند."],
  pp_retry: ["Retry the {n} that need attention", "تلاش دوباره برای {n} مورد نیازمند بررسی"], pp_details: ["Details", "جزئیات"], pp_download: ["Download summary (CSV)", "دانلود خلاصه (CSV)"],
  pp_needsAttention: ["Needs attention", "نیازمند بررسی"], pp_none: ["Nothing matches this filter.", "موردی با این فیلتر یافت نشد."], pp_reason: ["Reason", "دلیل"],
  pp_retryTitle: ["Retry failed provisioning", "تلاش دوباره برای آماده‌سازی ناموفق"], pp_retryGo: ["Retry", "تلاش دوباره"],
  pp_retryAsk: ["{n} customers will be tried again. Only their missing or failed services are retried: verified services, passwords and keys are not touched, and nothing is charged.", "{n} مشتری دوباره تلاش می‌شوند. فقط سرویس‌های ساخته‌نشده یا ناموفق آن‌ها تکرار می‌شود: سرویس‌های تأییدشده، گذرواژه‌ها و کلیدها دست‌نخورده می‌مانند و هزینه‌ای کسر نمی‌شود."],
  pp_typeCount: ["Type {n} to confirm", "برای تأیید، عدد {n} را بنویسید"], pp_retried: ["{n} customers queued again.", "{n} مشتری دوباره در صف قرار گرفتند."],
  pp_created: ["Customers created. Their services are being provisioned automatically:", "مشتریان ساخته شدند. سرویس‌های آن‌ها خودکار آماده می‌شود:"],
  // Group Edit: one confirmed job for the whole authorized population
  gr_prov_title: ["Provision existing members", "آماده‌سازی اعضای موجود"],
  gr_prov_check: ["Check who needs provisioning", "بررسی افراد نیازمند آماده‌سازی"],
  gr_prov_matched: ["{n} members need provisioning. One confirmation queues all of them; nobody has to be picked in small batches.", "{n} عضو نیاز به آماده‌سازی دارند. یک تأیید همه را در صف می‌گذارد؛ نیازی به انتخاب دسته‌های کوچک نیست."],
  gr_prov_confirm: ["Provision {n} members", "آماده‌سازی {n} عضو"], gr_prov_done: ["{n} members queued. Progress is shown below.", "{n} عضو در صف قرار گرفتند. پیشرفت در زیر نمایش داده می‌شود."],
  gr_prov_none: ["Every authorized member already has what the group offers.", "همهٔ اعضای مجاز از قبل سرویس‌های گروه را دارند."],
  gr_prov_backend: ["No backend can serve {family} yet: {reason}. Members would be queued but cannot succeed until it is configured.", "فعلاً هیچ بک‌اندی نمی‌تواند {family} را ارائه دهد: {reason}. اعضا در صف می‌روند اما تا تنظیم بک‌اند موفق نمی‌شوند."],
  gr_impact_total: ["{n} entitled after the change", "{n} پس از تغییر مجاز می‌شوند"], gr_impact_done: ["{n} already provisioned", "{n} از قبل آماده‌اند"], gr_impact_queue: ["{n} would be queued", "{n} در صف قرار می‌گیرند"],
  gr_impact_backend: ["Backend not ready: {reason}", "بک‌اند آماده نیست: {reason}"],
  // Customer Edit
  sv_last_sync: ["Last sync", "آخرین همگام‌سازی"], sv_backend: ["Backend", "بک‌اند"],
  e_repair_limit: ["The limit must be a positive whole number (it is optional: leave it empty to process everyone in the scope).", "حد باید عدد صحیح مثبت باشد (اختیاری است: برای پردازش همهٔ محدوده خالی بگذارید)."],
  e_repair_count_changed: ["The list changed since you looked at it. Preview again, then confirm the new number.", "فهرست از زمان بررسی شما تغییر کرده است. دوباره پیش‌نمایش بگیرید و عدد جدید را تأیید کنید."],
}
export const provisioning = { fa: {}, en: {} }
for (const [key, [en, fa]] of Object.entries(D)) {
  provisioning.en[key] = en
  provisioning.fa[key] = fa
}
