// Android App Builder. [English, فارسی] pairs, merged into the main tables by i18n.js.
const D = {
  ab_nav: ["Android App Builder", "ساخت اپ اندروید"], ab_title: ["Android App Builder", "ساخت اپلیکیشن اندروید اختصاصی"],
  ab_lead: ["Build this installation's own Android app: your name, package and logo, connected from the start to this panel's domains. The reserved domain may have no DNS yet: the app tries it only when the primary cannot be reached, after you activate it (vip > Activate Reserved Domain).",
    "اپلیکیشن اندروید اختصاصی همین نصب را بسازید: با نام، Package و لوگوی خودتان که از ابتدا به دامنه‌های همین پنل وصل است. دامنهٔ ذخیره لازم نیست DNS داشته باشد؛ اپ فقط وقتی آن را امتحان می‌کند که دامنهٔ اصلی در دسترس نباشد و شما آن را فعال کرده باشید (vip > Activate Reserved Domain)."],
  ab_notInstalled: ["The build tools are not installed on this server. In SSH run vip and choose Install / Update Android App Builder (about 3 GB; ordinary installations do not need it).",
    "ابزار ساخت روی این سرور نصب نیست. در SSH دستور vip و گزینهٔ Install / Update Android App Builder را اجرا کنید (حدود ۳ گیگابایت؛ نصب معمولی به آن نیازی ندارد)."],
  ab_appName: ["App name", "نام اپلیکیشن"], ab_package: ["Package name", "Package Name"], ab_packageHint: ["For example com.yourname.vpn. Keep it for ever: a new package is a different app.", "مثلاً com.yourname.vpn. همیشه ثابت بماند: Package جدید یعنی یک اپ دیگر."],
  ab_versionName: ["Version name", "Version Name"], ab_versionCode: ["Version code", "Version Code"], ab_versionHint: ["Raise the version code for every update.", "برای هر به‌روزرسانی Version Code را بیشتر کنید."],
  ab_primary: ["Primary API domain", "دامنهٔ اصلی API"], ab_reserved: ["Reserved API domain (DNS not needed yet)", "دامنهٔ ذخیرهٔ API (فعلاً DNS لازم نیست)"],
  ab_serverDomains: ["Domains on this server", "دامنه‌های ثبت‌شده روی سرور"], ab_logo: ["Logo (square PNG, 192-2048 px, 512 px is ideal)", "لوگو (PNG مربع، ۱۹۲ تا ۲۰۴۸ پیکسل؛ ۵۱۲ بهترین است)"],
  ab_save: ["Save", "ذخیره"], ab_build: ["Build APK", "ساخت APK"], ab_builds: ["Builds", "Buildها"], ab_download: ["Download APK", "دانلود APK"], ab_log: ["Build log", "گزارش Build"],
  ab_source: ["Android source", "نسخهٔ سورس اندروید"], ab_signer: ["Signing key (SHA-256)", "کلید Signing (SHA-256)"],
  ab_keyWarning: ["Every build is signed with this installation's own permanent key, so a new APK installs over the old one. Back the key up (vip > Export Android Signing Key) and keep a copy off this server: if the key is lost, a new build cannot update the installed app and every user has to uninstall it first.",
    "همهٔ Buildها با کلید دائمی همین نصب Sign می‌شوند تا APK جدید روی نسخهٔ قبلی نصب شود. از کلید بکاپ بگیرید (vip > Export Android Signing Key) و یک نسخه بیرون از این سرور نگه دارید. اگر کلید از دست برود، Build جدید نمی‌تواند اپ نصب‌شده را به‌روز کند و همهٔ کاربران باید اول برنامه را حذف کنند."],
  ab_state_queued: ["Queued", "در صف"], ab_state_running: ["Building… (5-30 minutes)", "در حال ساخت… (۵ تا ۳۰ دقیقه)"], ab_state_done: ["Ready", "آماده"], ab_state_failed: ["Failed", "ناموفق"],
  e_builder_not_installed: ["The build tools are not installed (vip > Install / Update Android App Builder).", "ابزار ساخت نصب نیست (vip > Install / Update Android App Builder)."],
  e_package_and_primary_required: ["Set the package name and the primary domain first.", "اول Package Name و دامنهٔ اصلی را تعیین کنید."],
  e_logo_required: ["Upload a logo first.", "اول لوگو را بارگذاری کنید."], e_build_in_progress: ["A build is already running.", "یک Build در حال اجراست."],
  e_version_code_must_increase: ["Raise the version code above the last build's.", "Version Code باید از آخرین Build بیشتر باشد."],
  e_app_name_invalid: ["Use 1-30 characters without < > & \" ' \\ % @ ? #.", "۱ تا ۳۰ نویسه، بدون < > & \" ' \\ % @ ? #."],
  e_package_invalid: ["Use a package such as com.example.vpn (lowercase, at least two parts; VIPServer's own package is reserved).", "Package باید شبیه com.example.vpn باشد (حروف کوچک، حداقل دو بخش؛ Package خود VIPServer رزرو است)."],
  e_version_name_invalid: ["Use digits and dots, such as 1.0.3.", "فقط عدد و نقطه، مثل 1.0.3."], e_version_code_invalid: ["Use a whole number from 1.", "یک عدد صحیح از ۱ به بالا."],
  e_primary_invalid: ["Enter a domain name such as panel.example.com.", "یک نام دامنه مثل panel.example.com وارد کنید."], e_reserved_invalid: ["Enter a domain name such as spare.example.com.", "یک نام دامنه مثل spare.example.com وارد کنید."],
  e_reserved_same_as_primary: ["The reserved domain must differ from the primary.", "دامنهٔ ذخیره باید با دامنهٔ اصلی فرق کند."],
  e_logo_not_png: ["The logo must be a PNG file.", "لوگو باید فایل PNG باشد."], e_logo_size: ["Use a square PNG of 192-2048 px.", "یک PNG مربع بین ۱۹۲ و ۲۰۴۸ پیکسل."], e_logo_too_large: ["The logo is over 1 MB.", "حجم لوگو بیش از ۱ مگابایت است."],
}
export const appBuilder = { fa: {}, en: {} }
for (const [key, [en, fa]] of Object.entries(D)) {
  appBuilder.en[key] = en
  appBuilder.fa[key] = fa
}
