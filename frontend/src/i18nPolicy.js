// Text for the group-policy release (Owner, 2026-11-18): the group defines validity, traffic and Multi-Login; a customer inherits them and may override traffic and Multi-Login afterwards;
// the Multi-Login allowance is shared by every protocol; Accounting gets a custom date range and row numbers. [English, Persian] pairs merged into the main table by i18n.js.
const D = {
  // ---- policy wording
  ml_label: ["Multi-Login", "چندورودی (Multi-Login)"],
  ml_group: ["Multi-Login (maximum simultaneous VPN connections)", "چندورودی (حداکثر اتصال هم‌زمان VPN)"],
  ml_groupHint: ["Shared by every protocol of a customer: Classic, WireGuard and Proxy together. Customers inherit it unless changed on the customer.", "برای همهٔ پروتکل‌های یک مشتری مشترک است (کلاسیک، WireGuard و پروکسی با هم). مگر روی خود مشتری تغییر کند، مشتری آن را از گروه می‌گیرد."],
  ml_max: ["Maximum simultaneous connections", "حداکثر اتصال هم‌زمان"],
  bk_sessionsN: ["Multi-Login {n}", "چندورودی {n}"],
  pl_policy: ["Traffic and Multi-Login", "حجم و چندورودی"],
  pl_traffic: ["Traffic", "حجم ترافیک"],
  pl_inheritGroup: ["Inherit from group", "ارث‌بری از گروه"],
  pl_custom: ["Custom", "سفارشی"],
  pl_customUnlimited: ["Custom: Unlimited", "سفارشی: نامحدود"],
  pl_customFixed: ["Custom: fixed amount", "سفارشی: مقدار ثابت"],
  pl_amount: ["Amount", "مقدار"],
  pl_ispCeiling: ["The ISP allows at most {n}.", "نمایندگی حداکثر {n} را مجاز می‌داند."],
  pl_limitedByIsp: ["limited by the ISP", "محدود شده توسط نمایندگی"],
  // ---- Application -> Publish: the global Multi-Login controls
  cn_title: ["Multi-Login: simultaneous VPN connections", "چندورودی: اتصال‌های هم‌زمان VPN"],
  cn_lead: ["Each customer has ONE shared allowance of simultaneous VPN connections for all protocols together: the customer's own Multi-Login when set, otherwise the group's. Only the EXTRA connection is ever refused; an existing connection is never disconnected. It is off until you turn it on.", "هر مشتری یک سقف مشترک اتصال هم‌زمان برای همهٔ پروتکل‌ها دارد: چندورودی خود مشتری اگر تعیین شده باشد، وگرنه چندورودی گروه. فقط اتصال اضافه رد می‌شود و اتصال موجود هرگز قطع نمی‌شود. تا وقتی روشن نکنید خاموش است."],
  cn_enforce: ["Enforce: refuse the extra connection", "اجباری: اتصال اضافه را رد می‌کند"],
  cn_peer: ["Admission control for WireGuard and Proxy", "کنترل پذیرش برای WireGuard و پروکسی"],
  cn_peerOn: ["On: keep idle WireGuard peers and Proxy clients switched off while the allowance is full (needs Enforce)", "روشن: تا وقتی سقف پر است، همتاهای بیکار WireGuard و کاربران بیکار پروکسی خاموش بمانند (نیازمند حالت اجباری)"],
  cn_exclusive: ["One service type at a time", "فقط یک نوع سرویس هم‌زمان"], cn_exclusiveOn: ["Classic VPN, WireGuard and Proxy are never in use together", "Classic VPN، WireGuard و پروکسی هرگز با هم استفاده نمی‌شوند"],
  cn_exclusiveNote: ["Separate from Multi-Login: the number of connections of the same type stays the group's or the customer's limit. The connection that started first is kept. After leaving WireGuard or Proxy, a Classic VPN login can be refused for up to about three minutes, until the last handshake is old.", "جدا از Multi-Login: تعداد اتصال هم‌نوع همان سقف گروه یا مشتری است. اتصالی که اول شروع شده می‌ماند. بعد از ترک WireGuard یا پروکسی، ورود Classic VPN ممکن است تا حدود سه دقیقه رد شود تا آخرین handshake قدیمی شود."],
  cn_peerNote: ["An enabled scoped scheduler can revoke excess WireGuard peers or panel clients after observing them. Traffic can pass before the next check. FreeRADIUS checks capacity during sign-in.", "زمان‌بند فعال و محدود به دامنهٔ انتخابی می‌تواند همتای وایرگارد یا کاربر اضافهٔ پنل را پس از مشاهده قطع کند. ممکن است پیش از بررسی بعدی ترافیک عبور کند. FreeRADIUS ظرفیت را هنگام ورود بررسی می‌کند."],
  cn_families: ["Which protocols are really enforced", "کدام پروتکل‌ها واقعاً اعمال می‌شوند"],
  cn_family: ["Protocol", "پروتکل"], cn_how: ["How", "روش"], cn_status: ["Status", "وضعیت"],
  cn_fam_classic: ["Classic VPN (L2TP, SSTP, OpenVPN, IKEv2)", "کلاسیک (L2TP، SSTP، OpenVPN، IKEv2)"],
  cn_fam_wireguard: ["WireGuard", "WireGuard"],
  cn_fam_proxy: ["Proxy (VLESS, VMess, Trojan, Shadowsocks)", "پروکسی (VLESS، VMess، Trojan، Shadowsocks)"],
  cn_method_radius_reject: ["The extra login is refused by AccountingPlus (Access-Reject)", "ورود اضافه توسط AccountingPlus رد می‌شود (Access-Reject)"],
  cn_method_peer_control: ["Idle peers/clients are switched off while the allowance is full", "همتاها/کاربران بیکار تا وقتی سقف پر است خاموش می‌مانند"],
  cn_method_scoped_reconcile: ["Selected peers or clients are disabled when observations show excess usage", "همتاها یا کاربران انتخاب‌شده پس از مشاهدهٔ استفادهٔ بیش از سقف غیرفعال می‌شوند"],
  cn_method_none: ["Counted only; the app refuses when it asks for the profile", "فقط شمرده می‌شود؛ برنامه هنگام درخواست پروفایل رد می‌کند"],
  cn_detect_radius_accounting: ["Detected from RADIUS accounting (authoritative)", "از حسابداری RADIUS تشخیص داده می‌شود (مرجع)"],
  cn_detect_router_handshake: ["Detected from the router's last handshake (observed; one peer = one connection)", "از آخرین دست‌دهی روتر تشخیص داده می‌شود (مشاهده‌ای؛ یک همتا = یک اتصال)"],
  cn_detect_panel_online: ["Detected from the panel's online state (observed; one client = one connection)", "از وضعیت آنلاین پنل تشخیص داده می‌شود (مشاهده‌ای؛ یک کاربر = یک اتصال)"],
  cn_state_excluded: ["Not limited at this stage (counted as a used place)", "در این مرحله محدود نمی‌شود (یک جای پرشده شمرده می‌شود)"],
  cn_verified_not_enforced: ["Its peers keep their own policy; no multi-device limit is applied", "همتاهای آن سیاست خودشان را دارند؛ محدودیت چنددستگاهی اعمال نمی‌شود"],
  cn_state_enforced: ["Enforced", "اعمال می‌شود"],
  cn_state_observed: ["Observed only: not refused", "فقط مشاهده می‌شود: رد نمی‌شود"],
  cn_state_notEnforced: ["Not enforced (policy off or monitor)", "اعمال نمی‌شود (سیاست خاموش یا پایش)"],
  cn_verified_lab_real_tunnels_same_family_only: ["Same-family cap verified in the lab with real tunnels; the cross-protocol rule only by simulation", "سقف هم‌خانواده در آزمایشگاه با تونل واقعی آزموده شده؛ قاعدهٔ بین‌پروتکلی فقط با شبیه‌سازی"],
  cn_verified_simulated_only: ["Simulated only: not verified on a real router or panel", "فقط شبیه‌سازی شده: روی روتر یا پنل واقعی آزموده نشده"],
  cn_verified_scoped_observation: ["Scoped scheduler active. Reconciliation follows observation.", "زمان‌بند دامنهٔ انتخابی فعال است. اعمال محدودیت پس از مشاهده انجام می‌شود."],
  cn_customerTitle: ["Active connections", "اتصال‌های فعال"],
  cn_complete: ["real-time count", "شمارش لحظه‌ای"], cn_incomplete: ["not a real-time count: a router or panel reading is old", "شمارش لحظه‌ای نیست: خوانش روتر یا پنل قدیمی است"],
  // ---- Accounting: custom date range and row numbers
  ac_p_custom: ["Custom Date Range", "بازه تاریخی دلخواه"],
  ac_from: ["From Date", "از تاریخ"], ac_to: ["To Date", "تا تاریخ"],
  ac_rowNo: ["No.", "ردیف"],
  e_date_invalid: ["The date range is not valid: pick a From Date that is not after the To Date.", "بازهٔ تاریخ معتبر نیست: «از تاریخ» نباید بعد از «تا تاریخ» باشد."],
}
export const policy = { fa: {}, en: {} }
for (const [key, [en, fa]] of Object.entries(D)) {
  policy.en[key] = en
  policy.fa[key] = fa
}
