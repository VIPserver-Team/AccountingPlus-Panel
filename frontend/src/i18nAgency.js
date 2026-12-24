// Agency (multi-level resellers). [English, فارسی] pairs, merged into the main tables by i18n.js.
const D = {
  agy_nav: ["Agency", "نمایندگی"], agy_title: ["Agency network", "شبکهٔ نمایندگی"],
  agy_lead: ["Every agent below you, its rial wallet and its account quota per group. Money and quota move only between an agent and its direct upstream, at the upstream's price.", "همهٔ نمایندگان زیرمجموعه، کیف پول ریالی و موجودی اکانت هر گروه. پول و سهمیه فقط بین نماینده و بالادست مستقیمش و با قیمت بالادست جابه‌جا می‌شود."],
  agy_agents: ["Agents", "نمایندگان"], agy_wallet: ["Wallet", "کیف پول"], agy_users: ["Users", "کاربران"], agy_quota: ["Account quota", "موجودی اکانت"],
  agy_upstream: ["Upstream", "بالادست"], agy_direct: ["Direct agents", "نماینده مستقیم"], agy_all: ["All sub-agents", "کل زیرشاخه"],
  agy_buyPrices: ["Buy prices", "قیمت خرید"], agy_sellPrices: ["Sell prices", "قیمت فروش"], agy_bots: ["Sales bots", "ربات‌های فروش"], agy_phone: ["Phone number", "شماره موبایل"],
  agy_pickAgent: ["Pick an agent from the list.", "یک نماینده را از فهرست انتخاب کنید."],
  agy_charge: ["Charge wallet", "شارژ کیف پول"], agy_recall: ["Reduce / correct wallet", "کاهش یا اصلاح کیف پول"], agy_amount: ["Amount (toman)", "مبلغ (تومان)"],
  agy_reason: ["Reason", "دلیل"], agy_supply: ["Supply quota (GOD, free)", "تأمین سهمیه (GOD، رایگان)"], agy_trade: ["Sell quota to this agent", "فروش سهمیه به این نماینده"],
  agy_buy: ["Buy quota from upstream", "خرید سهمیه از بالادست"], agy_group: ["Group", "گروه"], agy_qty: ["Quantity", "تعداد"],
  agy_price: ["Set price", "تعیین قیمت"], agy_priceFor: ["For", "برای"], agy_forCustomers: ["End customers", "مشتریان نهایی"], agy_forAnyAgent: ["All direct agents", "همهٔ نمایندگان مستقیم"],
  agy_priceHint: ["Leave empty to withdraw the group (not offered).", "خالی بگذارید تا گروه عرضه نشود."], agy_apply: ["Apply", "اعمال"],
  agy_history: ["History", "تاریخچه"], agy_walletHistory: ["Wallet history", "تاریخچهٔ کیف پول"], agy_quotaHistory: ["Quota history", "تاریخچهٔ سهمیه"],
  agy_search: ["Search", "جستجو"], agy_owner: ["Owner agent", "نمایندهٔ مالک"], agy_path: ["Branch", "شاخه"], agy_none: ["Nothing found.", "موردی یافت نشد."],
  agy_date: ["Date", "تاریخ"], agy_type: ["Type", "نوع"], agy_balance: ["Balance", "موجودی"],
  agy_report: ["Sales report", "گزارش فروش"], agy_days: ["Days", "روز"], agy_boughtQuota: ["Quota bought from upstream", "خرید سهمیه از بالادست"], agy_soldQuota: ["Quota sold to agents", "فروش سهمیه به نمایندگان"],
  agy_customerSales: ["Sales to customers", "فروش به مشتریان"], agy_botOrders: ["Bot orders", "سفارش‌های ربات"], agy_times: ["times", "بار"], agy_activity: ["Activity", "فعالیت"],
  agy_usersBelow: ["Customers in this branch", "کاربران این شاخه"], agy_perms: ["Permissions", "دسترسی‌ها"], agy_permsLead: ["Only permissions you hold yourself can be handed down.", "فقط مجوزهایی که خودتان دارید قابل واگذاری است."],
  agy_phoneChanges: ["Phone change requests (GOD)", "درخواست‌های تغییر شماره (GOD)"], agy_approve: ["Approve", "تأیید"], agy_reject: ["Reject", "رد"], agy_current: ["Current", "فعلی"], agy_requested: ["Requested", "درخواستی"],
  e_group_duration_missing: ["This group has no duration yet. An agent can sell it only after the Administrator sets its duration on the Groups page.", "مدت این گروه هنوز تعیین نشده است. نماینده فقط بعد از تعیین مدت توسط Administrator در صفحهٔ گروه‌ها می‌تواند آن را بفروشد."],
  e_upgrade_by_purchase_only: ["A better group or more connections is given only by renewing in that group.", "گروه بهتر یا اتصال بیشتر فقط با تمدید در همان گروه داده می‌شود."], e_group_offer_needs_god: ["Only the Administrator can make a group offer more.", "افزایش امکانات گروه فقط توسط Administrator ممکن است."],
  e_volume_by_purchase_only: ["Volume is increased only by a sale (renewal or extra volume).", "افزایش حجم فقط با فروش (تمدید یا حجم اضافه) ممکن است."],
  e_extend_by_renewal_only: ["Validity is extended by renewing, not by editing the date.", "افزایش اعتبار فقط از طریق تمدید ممکن است."],
  agy_phoneList: ["Registered phone numbers", "فهرست شماره‌های ثبت‌شده"], agy_kind_agent: ["Agent / admin", "نماینده / مدیر"], agy_kind_customer: ["Customer", "مشتری"], agy_kind_unlinked: ["Registered, no account yet", "ثبت‌شده، بدون حساب"],
  tk_title: ["Support tickets", "تیکت‌های پشتیبانی"], tk_lead: ["Messages customers sent from the sales bots. A reply reaches the customer in the bot within a minute.", "پیام‌هایی که مشتریان از ربات فروش فرستاده‌اند. پاسخ شما ظرف یک دقیقه در ربات به مشتری می‌رسد."],
  tk_open: ["Open", "باز"], tk_all: ["All", "همه"], tk_answered: ["Answered", "پاسخ داده شد"], tk_needInfo: ["Waiting for the customer", "منتظر توضیح مشتری"], tk_closed: ["Closed", "بسته"],
  tk_subject: ["Subject", "موضوع"], tk_updated: ["Updated", "به‌روزرسانی"], tk_customer: ["Customer", "مشتری"], tk_support: ["Support", "پشتیبانی"], tk_image: ["(image)", "(تصویر)"],
  tk_reply: ["Write a reply…", "پاسخ را بنویسید…"], tk_send: ["Send reply", "ارسال پاسخ"], tk_askInfo: ["Ask for details", "درخواست توضیح"], tk_close: ["Close ticket", "بستن تیکت"], tk_nav: ["Tickets", "تیکت‌ها"],
  agy_done: ["Done.", "انجام شد."], agy_noGroup: ["No group is offered.", "گروهی عرضه نشده است."],
  e_insufficient_funds: ["The wallet balance is not enough.", "موجودی کیف پول کافی نیست."], e_insufficient_quota: ["Not enough account quota of this group.", "موجودی اکانت این گروه کافی نیست."],
  e_group_not_offered: ["This group has no price or permission for this buyer.", "این گروه برای این خریدار قیمت یا مجوز ندارد."], e_god_only: ["Only GOD can do this.", "این کار فقط برای GOD است."],
  e_not_below_you: ["This agent is not below you.", "این نماینده زیرمجموعهٔ شما نیست."], e_buyer_not_direct: ["Prices are set for a direct sub-agent, all agents, or customers.", "قیمت برای زیرمجموعهٔ مستقیم، همهٔ نمایندگان یا مشتریان تعیین می‌شود."],
  e_group_not_allowed_for_you: ["You cannot offer a group you are not allowed to buy.", "گروهی را که خودتان اجازهٔ خرید آن را ندارید نمی‌توانید عرضه کنید."],
  e_quantity_invalid: ["The quantity is not valid.", "تعداد معتبر نیست."], e_price_invalid: ["The price is not valid.", "قیمت معتبر نیست."], e_phone_invalid: ["The phone number is not valid.", "شماره معتبر نیست."],
}
export const agency = { fa: {}, en: {} }
for (const [key, [en, fa]] of Object.entries(D)) {
  agency.en[key] = en
  agency.fa[key] = fa
}
