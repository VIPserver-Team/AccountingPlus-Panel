import { createApp } from "vue"
import { createRouter, createWebHistory } from "vue-router"
import App from "./App.vue"
import { applyLocale } from "./i18n"
import { isLegacyListRoute, legacyListRedirect } from "./advancedSearch"
import Account from "./views/Account.vue"
import Accounting from "./views/Accounting.vue"
import Agency from "./views/Agency.vue"
import Tickets from "./views/Tickets.vue"
import Audit from "./views/Audit.vue"
import Backups from "./views/Backups.vue"
import Telegram from "./views/Telegram.vue"
import Import from "./views/Import.vue"
import Customers from "./views/Customers.vue"
import CustomerSearch from "./views/CustomerSearch.vue"
import Groups from "./views/Groups.vue"
import Home from "./views/Home.vue"
import Login from "./views/Login.vue"
import Portal from "./views/Portal.vue"
import Nas from "./views/Nas.vue"
import Application from "./views/Application.vue"
import Pricing from "./views/Pricing.vue"
import Ras from "./views/Ras.vue"
import Reports from "./views/Reports.vue"
import Resellers from "./views/Resellers.vue"
import Sessions from "./views/Sessions.vue"
import Sanaei from "./views/Sanaei.vue"
import Shahan from "./views/Shahan.vue"
import Servers from "./views/Servers.vue"
import Settings from "./views/Settings.vue"
import Tunnels from "./views/Tunnels.vue"
import User from "./views/User.vue"
import Wallet from "./views/Wallet.vue"
import WireGuard from "./views/WireGuard.vue"
import "./themes.css"
import "./style.css"
import "./refine.css"
import "./galaxy.css"
import "./sanaeiLayout.css"
import { watchDialogs } from "./dialogFocus"

applyLocale()
const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: "/login", component: Login },
    { path: "/", component: Home },
    { path: "/users", component: Customers },
    { path: "/customer-search", component: CustomerSearch },
    { path: "/users/:id", component: User },
    { path: "/customers", redirect: "/users" },
    { path: "/c", component: Portal },          // a customer's personal page (the token is in the URL fragment); no sign-in
    { path: "/groups", component: Groups },
    { path: "/admins", redirect: "/resellers" },
    { path: "/resellers", component: Resellers },
    { path: "/agency", component: Agency },
    { path: "/tickets", component: Tickets },
    { path: "/wallet", component: Wallet },
    { path: "/pricing", component: Pricing },
    { path: "/accounting", component: Accounting },
    { path: "/online", component: Sessions, props: { mode: "online" } },
    { path: "/connections", component: Sessions, props: { mode: "logs" } },
    { path: "/sessions", redirect: "/online" },
    { path: "/reports", component: Reports },
    { path: "/wireguard", component: WireGuard },
    { path: "/ras", component: Ras },
    { path: "/servers", component: Servers },
    { path: "/sanaei", component: Sanaei },
    { path: "/shahan", component: Shahan },
    { path: "/tunnels", component: Tunnels },
    { path: "/nas", component: Nas },
    { path: "/application", component: Application },
    { path: "/openvpn-profile", redirect: { path: "/application", query: { tab: "openvpn" } } },       // the old pages: kept as links, now tabs of Application
    { path: "/app-servers", redirect: { path: "/application", query: { tab: "servers" } } },
    { path: "/audit", component: Audit },
    { path: "/backups", component: Backups },
    { path: "/app-builder", component: () => import("./views/AppBuilder.vue") },
    { path: "/domains", component: () => import("./views/DomainSsl.vue") },
    { path: "/import", component: Import },
    { path: "/telegram", component: Telegram },
    { path: "/account", component: Account },
    { path: "/settings", component: Settings },
    { path: "/coverage", redirect: "/settings" },
  ],
})
router.beforeEach((to) => {
  if (to.path !== "/login" && to.path !== "/c" && !localStorage.getItem("ng-token")) return "/login"
  if (isLegacyListRoute(to)) return legacyListRedirect(to)          // the old customer list is the one Customer Search now: its links land there with the same conditions
})
createApp(App).use(router).mount("#app")
watchDialogs()
