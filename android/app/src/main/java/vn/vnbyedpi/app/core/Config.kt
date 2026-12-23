package vn.vnbyedpi.app.core

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

enum class AppMode {
    VPN,
    PROXY
}

data class Strategy(
    val tlsRecSplit: Boolean = true,
    val splitFirst: Int = 1,
    val splitSni: Boolean = true,
    val sniCuts: Int = 1,
    val disorder: Boolean = false,
    val disorderTtl: Int = 2,
    val oob: Boolean = false,
    val fake: Boolean = false,
    val fakeTtl: Int = 3,
    val fakeSni: String = "www.w3.org",
    val httpHostCase: Boolean = true,
    val httpRemoveSpace: Boolean = true,
    val httpSplit: Boolean = true
)

data class Preset(
    val name: String,
    val desc: String,
    val strategy: Strategy
)

data class DohServer(
    val name: String,
    val host: String,
    val path: String,
    val ips: List<String>
)

object Defaults {
    const val CUSTOM_INDEX = 6

    val PRESETS: List<Preset> = listOf(
        Preset(
            name = "1. Cơ bản – Chia khung TLS (Nhẹ nhất)",
            desc = "Cắt bản ghi TLS ngay giữa tên miền SNI. Hoạt động ổn định cả trên Wi-Fi và 4G/5G.",
            strategy = Strategy(
                tlsRecSplit = true,
                splitFirst = 0,
                splitSni = false,
                sniCuts = 1,
                disorder = false,
                oob = false,
                fake = false
            )
        ),
        Preset(
            name = "2. Khuyên dùng – Chia khung TLS + Chia gói ★",
            desc = "Cắt bản ghi TLS giữa SNI kết hợp tách gói TCP tại byte 1 và giữa tên miền. Ổn định trên mọi mạng Wi-Fi và 4G/5G.",
            strategy = Strategy(
                tlsRecSplit = true,
                splitFirst = 1,
                splitSni = true,
                sniCuts = 1,
                disorder = false,
                oob = false,
                fake = false
            )
        ),
        Preset(
            name = "3. Nâng cao – Chia khung TLS + Đảo gói",
            desc = "Cắt bản ghi TLS, tách gói TCP và đảo thứ tự mảnh đầu bằng TTL thấp. Dùng khi chế độ 2 chưa vượt được DPI gắt.",
            strategy = Strategy(
                tlsRecSplit = true,
                splitFirst = 1,
                splitSni = true,
                sniCuts = 1,
                disorder = true,
                disorderTtl = 2,
                oob = false,
                fake = false
            )
        ),
        Preset(
            name = "4. Kiểu ByeDPI – OOB + Chia khung TLS",
            desc = "Chèn byte khẩn cấp TCP (OOB) ngay giữa tên miền kết hợp cắt bản ghi TLS. Dùng khi chế độ 3 chưa vào được.",
            strategy = Strategy(
                tlsRecSplit = true,
                splitFirst = 1,
                splitSni = true,
                sniCuts = 1,
                disorder = false,
                oob = true,
                fake = false
            )
        ),
        Preset(
            name = "5. Mồi TTL thấp + Chia gói",
            desc = "Gửi gói ClientHello giả với TTL thấp đánh lừa bộ lọc nhà mạng rồi cắt-tách gói thật.",
            strategy = Strategy(
                tlsRecSplit = true,
                splitFirst = 1,
                splitSni = true,
                sniCuts = 1,
                disorder = false,
                oob = false,
                fake = true,
                fakeTtl = 3
            )
        ),
        Preset(
            name = "6. Tối đa – Đa kỹ thuật vượt chặn gắt",
            desc = "Kết hợp Chia khung TLS + cắt 3 nhát trong SNI + OOB + Đảo thứ tự mảnh. Dùng khi các chế độ khác đều bị chặn.",
            strategy = Strategy(
                tlsRecSplit = true,
                splitFirst = 1,
                splitSni = true,
                sniCuts = 3,
                disorder = true,
                disorderTtl = 2,
                oob = true,
                fake = false
            )
        )
    )

    val DOH_SERVERS: List<DohServer> = listOf(
        DohServer("Cloudflare (1.1.1.1)", "cloudflare-dns.com", "/dns-query", listOf("1.1.1.1", "1.0.0.1")),
        DohServer("Google (8.8.8.8)", "dns.google", "/dns-query", listOf("8.8.8.8", "8.8.4.4")),
        DohServer("AdGuard DNS", "dns.adguard-dns.com", "/dns-query", listOf("94.140.14.14", "94.140.15.15")),
        DohServer("Quad9 (9.9.9.9)", "dns.quad9.net", "/dns-query", listOf("9.9.9.9", "149.112.112.112")),
        DohServer("NextDNS", "dns.nextdns.io", "/dns-query", listOf("45.90.28.0", "45.90.30.0")),
        DohServer("OpenDNS", "doh.opendns.com", "/dns-query", listOf("208.67.222.222", "208.67.220.220"))
    )

    const val URLS_STEAM =
        "https://store.steampowered.com/\nhttps://steamcommunity.com/\nhttps://api.steampowered.com/ISteamWebAPIUtil/GetServerInfo/v1/"
    const val URLS_DISCORD =
        "https://discord.com/\nhttps://gateway.discord.gg/\nhttps://cdn.discordapp.com/"
    const val URLS_STEAM_DISCORD =
        "https://store.steampowered.com/\nhttps://steamcommunity.com/\nhttps://discord.com/\nhttps://cdn.discordapp.com/"

    const val DEFAULT_HOSTS = """steampowered.com
steamcommunity.com
steamstatic.com
steamcontent.com
steamserver.net
steamusercontent.com
steamgames.com
steam-chat.com
steamcdn-a.akamaihd.net
valvesoftware.com
s.team
discord.com
discord.gg
discordapp.com
discordapp.net
discord.media
"""

    const val DEFAULT_EXCLUDES = """# Cổng dịch vụ công & giáo dục VN
gov.vn
edu.vn
# Ngân hàng & ví điện tử VN
vietcombank.com.vn
techcombank.com.vn
mbbank.com.vn
acb.com.vn
bidv.com.vn
vietinbank.com.vn
vpbank.com.vn
tpb.vn
sacombank.com.vn
vib.com.vn
hdbank.com.vn
ocb.com.vn
zalopay.vn
momo.vn
vnpay.vn
"""

    /** Các gói ứng dụng phổ biến để người dùng chọn nhanh trong mục Ứng dụng */
    val QUICK_TARGET_PACKAGES = setOf(
        "com.valvesoftware.android.steam.community",
        "com.discord",
        "com.android.chrome",
        "org.mozilla.firefox",
        "com.microsoft.emmx",
        "com.brave.browser",
        "com.opera.browser",
        "org.telegram.messenger",
        "com.google.android.youtube"
    )

    /** Các ứng dụng ngân hàng, ví điện tử, dịch vụ công và app truyện/thương mại thường tự chặn VPN */
    val DEFAULT_EXCLUDED_APPS = setOf(
        "com.goldenfive.thegioitruyentranh", // G5 Truyện (G5 thế giới truyện manhua)
        "vn.gov.vneid",
        "com.VCB",
        "com.mbmobile",
        "vn.com.techcombank.bb.app",
        "com.vnpay.bidv",
        "com.vietinbank.ipay",
        "mobile.acb.com.vn",
        "com.vnpay.vpbankonline",
        "com.tpb.mb.gprsandroid",
        "com.sacombank.ewallet",
        "com.vib.myvib2",
        "com.mservice.momotransfer",
        "vn.com.vng.zalopay",
        "com.vnpay.ewallet",
        "com.beeasy.toppay",
        "com.grabtaxi.passenger",
        "com.shopee.vn"
    )
}

data class Config(
    val mode: AppMode = AppMode.VPN,
    val proxyPort: Int = 1080,
    val preset: Int = 1,
    val custom: Strategy = Strategy(),
    val dnsEnabled: Boolean = true,
    val dnsServer: Int = 0,
    val httpEnabled: Boolean = true,
    val quicBlock: Boolean = true,
    val onlyListedDomains: Boolean = false,
    val hostList: String = Defaults.DEFAULT_HOSTS,
    val excludeList: String = Defaults.DEFAULT_EXCLUDES,
    val onlySelectedApps: Boolean = false,
    val selectedApps: Set<String> = emptySet(),
    val excludedApps: Set<String> = Defaults.DEFAULT_EXCLUDED_APPS,
    val startOnBoot: Boolean = false,
    val testUrls: String = Defaults.URLS_STEAM
) {
    fun strategy(): Strategy {
        return if (preset >= Defaults.CUSTOM_INDEX) {
            custom
        } else {
            Defaults.PRESETS.getOrNull(preset)?.strategy ?: Strategy()
        }
    }

    fun strategyName(): String {
        return if (preset >= Defaults.CUSTOM_INDEX) {
            "7. Tự thiết lập (Nâng cao)"
        } else {
            Defaults.PRESETS.getOrNull(preset)?.name ?: ""
        }
    }

    fun parsedHosts(): List<String> = parseDomains(hostList)
    fun parsedExcludes(): List<String> = parseDomains(excludeList)

    fun hostCount(): Int = countDomains(hostList)
    fun excludeCount(): Int = countDomains(excludeList)

    fun shouldProcessHost(host: String?, hosts: List<String>, excludes: List<String>): Boolean {
        if (host.isNullOrEmpty()) return !onlyListedDomains
        return if (onlyListedDomains) {
            matchesDomain(hosts, host)
        } else {
            !matchesDomain(excludes, host)
        }
    }

    companion object {
        fun parseDomains(raw: String): List<String> {
            return raw.lineSequence()
                .map { it.trim().removePrefix("*.").removePrefix(".").lowercase() }
                .filter { it.isNotEmpty() && !it.startsWith('#') }
                .toList()
        }

        fun countDomains(raw: String): Int {
            return raw.lineSequence()
                .map { it.trim().removePrefix("*.").removePrefix(".") }
                .count { it.isNotEmpty() && !it.startsWith('#') }
        }

        fun matchesDomain(list: List<String>, host: String): Boolean {
            val h = host.lowercase()
            for (d in list) {
                if (h == d) return true
                if (h.length > d.length && h.endsWith(d) && h[h.length - d.length - 1] == '.') {
                    return true
                }
            }
            return false
        }
    }
}

object ConfigStore {
    private const val PREF_NAME = "vnbyedpi_prefs"
    private const val KEY_JSON = "config_json"
    private const val SCHEMA_VERSION = 2

    fun load(ctx: Context): Config {
        val raw = ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).getString(KEY_JSON, null)
            ?: return Config()
        return fromJson(raw)
    }

    fun save(ctx: Context, cfg: Config) {
        ctx.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_JSON, toJson(cfg))
            .apply()
    }

    fun toJson(cfg: Config): String {
        val c = cfg.custom
        val cj = JSONObject().apply {
            put("tlsRecSplit", c.tlsRecSplit)
            put("splitFirst", c.splitFirst)
            put("splitSni", c.splitSni)
            put("sniCuts", c.sniCuts)
            put("disorder", c.disorder)
            put("disorderTtl", c.disorderTtl)
            put("oob", c.oob)
            put("fake", c.fake)
            put("fakeTtl", c.fakeTtl)
            put("fakeSni", c.fakeSni)
            put("httpHostCase", c.httpHostCase)
            put("httpRemoveSpace", c.httpRemoveSpace)
            put("httpSplit", c.httpSplit)
        }
        return JSONObject().apply {
            put("schemaVersion", SCHEMA_VERSION)
            put("mode", cfg.mode.name)
            put("proxyPort", cfg.proxyPort)
            put("preset", cfg.preset)
            put("custom", cj)
            put("dnsEnabled", cfg.dnsEnabled)
            put("dnsServer", cfg.dnsServer)
            put("httpEnabled", cfg.httpEnabled)
            put("quicBlock", cfg.quicBlock)
            put("onlyListedDomains", cfg.onlyListedDomains)
            put("hostList", cfg.hostList)
            put("excludeList", cfg.excludeList)
            put("onlySelectedApps", cfg.onlySelectedApps)
            put("selectedApps", JSONArray(cfg.selectedApps.toList()))
            put("excludedApps", JSONArray(cfg.excludedApps.toList()))
            put("startOnBoot", cfg.startOnBoot)
            put("testUrls", cfg.testUrls)
        }.toString()
    }

    fun fromJson(raw: String): Config {
        return try {
            val j = JSONObject(raw)
            val d = Config()
            val cj = j.optJSONObject("custom")
            val custom = if (cj != null) {
                Strategy(
                    tlsRecSplit = cj.optBoolean("tlsRecSplit", d.custom.tlsRecSplit),
                    splitFirst = cj.optInt("splitFirst", d.custom.splitFirst).coerceIn(0, 40),
                    splitSni = cj.optBoolean("splitSni", d.custom.splitSni),
                    sniCuts = cj.optInt("sniCuts", d.custom.sniCuts).coerceIn(1, 4),
                    disorder = cj.optBoolean("disorder", d.custom.disorder),
                    disorderTtl = cj.optInt("disorderTtl", d.custom.disorderTtl).coerceIn(1, 10),
                    oob = cj.optBoolean("oob", d.custom.oob),
                    fake = cj.optBoolean("fake", d.custom.fake),
                    fakeTtl = cj.optInt("fakeTtl", d.custom.fakeTtl).coerceIn(1, 12),
                    fakeSni = cj.optString("fakeSni", d.custom.fakeSni),
                    httpHostCase = cj.optBoolean("httpHostCase", d.custom.httpHostCase),
                    httpRemoveSpace = cj.optBoolean("httpRemoveSpace", d.custom.httpRemoveSpace),
                    httpSplit = cj.optBoolean("httpSplit", d.custom.httpSplit)
                )
            } else {
                d.custom
            }
            val schemaVer = j.optInt("schemaVersion", 1)
            val savedExcluded = readStringSet(j.optJSONArray("excludedApps"))
            val effectiveExcluded = migrateExcludedApps(schemaVer, savedExcluded)
            Config(
                mode = runCatching { AppMode.valueOf(j.optString("mode", d.mode.name)) }.getOrDefault(d.mode),
                proxyPort = j.optInt("proxyPort", d.proxyPort).coerceIn(1024, 65535),
                preset = j.optInt("preset", d.preset).coerceIn(0, Defaults.CUSTOM_INDEX),
                custom = custom,
                dnsEnabled = j.optBoolean("dnsEnabled", d.dnsEnabled),
                dnsServer = j.optInt("dnsServer", d.dnsServer).coerceIn(0, Defaults.DOH_SERVERS.lastIndex),
                httpEnabled = j.optBoolean("httpEnabled", d.httpEnabled),
                quicBlock = j.optBoolean("quicBlock", d.quicBlock),
                onlyListedDomains = j.optBoolean("onlyListedDomains", d.onlyListedDomains),
                hostList = j.optString("hostList", d.hostList),
                excludeList = j.optString("excludeList", d.excludeList),
                onlySelectedApps = j.optBoolean("onlySelectedApps", d.onlySelectedApps),
                selectedApps = readStringSet(j.optJSONArray("selectedApps")),
                excludedApps = effectiveExcluded,
                startOnBoot = j.optBoolean("startOnBoot", d.startOnBoot),
                testUrls = j.optString("testUrls", d.testUrls)
            )
        } catch (_: Exception) {
            Config()
        }
    }

    internal fun migrateExcludedApps(schemaVer: Int, savedExcluded: Set<String>): Set<String> {
        return if (schemaVer < SCHEMA_VERSION && savedExcluded.isEmpty()) {
            Defaults.DEFAULT_EXCLUDED_APPS
        } else {
            savedExcluded
        }
    }

    private fun readStringSet(arr: JSONArray?): Set<String> {
        if (arr == null) return emptySet()
        val out = LinkedHashSet<String>(arr.length())
        for (i in 0 until arr.length()) {
            val s = arr.optString(i)
            if (s.isNotEmpty()) out.add(s)
        }
        return out
    }
}
