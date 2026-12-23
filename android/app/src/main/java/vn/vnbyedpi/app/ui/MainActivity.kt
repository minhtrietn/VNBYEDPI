package vn.vnbyedpi.app.ui

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.TextWatcher
import android.view.View
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.google.android.material.button.MaterialButton
import com.google.android.material.switchmaterial.SwitchMaterial
import vn.vnbyedpi.app.R
import vn.vnbyedpi.app.core.AppMode
import vn.vnbyedpi.app.core.AppState
import vn.vnbyedpi.app.core.Config
import vn.vnbyedpi.app.core.ConfigStore
import vn.vnbyedpi.app.core.Defaults
import vn.vnbyedpi.app.core.Strategy
import vn.vnbyedpi.app.net.AutoTester
import vn.vnbyedpi.app.service.ProxyForegroundService
import vn.vnbyedpi.app.service.VnByeDpiVpnService

class MainActivity : AppCompatActivity() {

    private val uiHandler = Handler(Looper.getMainLooper())
    private var cfg: Config = Config()
    private var lastPresetBeforeCustom: Int = 1
    private var suppressUiEvents = false
    private var installedApps: List<InstalledApp> = emptyList()
    private var appsLoaded = false
    private var lastRenderedLogSeq = -1L

    private lateinit var appAdapter: AppListAdapter

    // Header & nav
    private lateinit var tvStatusPill: TextView
    private lateinit var btnPower: MaterialButton
    private lateinit var bottomNav: BottomNavigationView
    private lateinit var pageHome: View
    private lateinit var pageTest: View
    private lateinit var pageApps: View
    private lateinit var pageWeb: View
    private lateinit var pageAdvanced: View

    // Home
    private lateinit var tvErrorBanner: TextView
    private lateinit var barPendingApply: View
    private lateinit var tvStatUptime: TextView
    private lateinit var tvStatUptimeSub: TextView
    private lateinit var tvStatTls: TextView
    private lateinit var tvStatDns: TextView
    private lateinit var tvStatDnsSub: TextView
    private lateinit var tvStatHttpQuic: TextView
    private lateinit var spPreset: Spinner
    private lateinit var tvPresetDesc: TextView
    private lateinit var btnModeVpn: MaterialButton
    private lateinit var btnModeProxy: MaterialButton
    private lateinit var rowProxyPort: View
    private lateinit var etProxyPort: EditText
    private lateinit var swDns: SwitchMaterial
    private lateinit var rowDohServer: View
    private lateinit var spDoh: Spinner
    private lateinit var swHttp: SwitchMaterial
    private lateinit var swQuic: SwitchMaterial
    private lateinit var swOnlyListedDomains: SwitchMaterial
    private lateinit var swStartOnBoot: SwitchMaterial

    // Auto-Test
    private lateinit var etTestUrls: EditText
    private lateinit var btnStartTest: MaterialButton
    private lateinit var btnStopTest: MaterialButton
    private lateinit var pbTesting: ProgressBar
    private lateinit var tvTestProgress: TextView
    private lateinit var cardTestResults: View
    private lateinit var boxTestRows: LinearLayout
    private lateinit var btnApplyBest: MaterialButton

    // Apps
    private lateinit var btnAppsExcludeMode: MaterialButton
    private lateinit var btnAppsIncludeMode: MaterialButton
    private lateinit var btnAppsQuickPick: MaterialButton
    private lateinit var tvAppsHelp: TextView
    private lateinit var etSearchApps: EditText
    private lateinit var tvAppsCount: TextView

    // Web domains
    private lateinit var btnWebAllExcept: MaterialButton
    private lateinit var btnWebOnlyListed: MaterialButton
    private lateinit var tvWebHelp: TextView
    private lateinit var btnWebRestore: MaterialButton
    private lateinit var tvWebCount: TextView
    private lateinit var etDomainList: EditText

    // Advanced & Log
    private lateinit var btnSubAdvanced: MaterialButton
    private lateinit var btnSubLog: MaterialButton
    private lateinit var boxSubAdvanced: View
    private lateinit var boxSubLog: View
    private lateinit var tvAdvStatus: TextView
    private lateinit var btnAdvToggleCustom: MaterialButton
    private lateinit var btnAdvCopyPreset: MaterialButton
    private lateinit var swTlsRec: SwitchMaterial
    private lateinit var tvSplitFirstLabel: TextView
    private lateinit var sbSplitFirst: SeekBar
    private lateinit var swSplitSni: SwitchMaterial
    private lateinit var tvSniCutsLabel: TextView
    private lateinit var sbSniCuts: SeekBar
    private lateinit var swDisorder: SwitchMaterial
    private lateinit var tvDisorderTtlLabel: TextView
    private lateinit var sbDisorderTtl: SeekBar
    private lateinit var swOob: SwitchMaterial
    private lateinit var swFake: SwitchMaterial
    private lateinit var tvFakeTtlLabel: TextView
    private lateinit var sbFakeTtl: SeekBar
    private lateinit var etFakeSni: EditText
    private lateinit var swHttpCase: SwitchMaterial
    private lateinit var swHttpSpace: SwitchMaterial
    private lateinit var swHttpSplit: SwitchMaterial
    private lateinit var tvLogCount: TextView
    private lateinit var tvLogBody: TextView
    private lateinit var svLogs: ScrollView

    private val vpnPermLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == RESULT_OK) {
            startActiveService()
        } else {
            AppState.log("Người dùng chưa cấp quyền VPN cục bộ.")
            refreshRuntimeUi()
        }
    }

    private val notifPermLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ -> }

    private val stateListener: () -> Unit = {
        uiHandler.post { refreshRuntimeUi() }
    }

    private val ticker = object : Runnable {
        override fun run() {
            if (AppState.running.get()) {
                refreshStatsOnly()
                if (boxSubLog.visibility == View.VISIBLE && pageAdvanced.visibility == View.VISIBLE) {
                    refreshLogsUi()
                }
            }
            uiHandler.postDelayed(this, 1000L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val root = findViewById<View>(R.id.rootContainer)
        ViewCompat.setOnApplyWindowInsetsListener(root) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        cfg = ConfigStore.load(this)
        lastPresetBeforeCustom = if (cfg.preset < Defaults.CUSTOM_INDEX) cfg.preset else 1

        bindViews()
        setupSpinners()
        setupListeners()
        syncAllControlsFromConfig()
        refreshRuntimeUi()
        refreshTestUi()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    override fun onStart() {
        super.onStart()
        AppState.addListener(stateListener)
        refreshRuntimeUi()
        refreshTestUi()
        uiHandler.removeCallbacks(ticker)
        uiHandler.postDelayed(ticker, 1000L)
    }

    override fun onStop() {
        uiHandler.removeCallbacks(ticker)
        AppState.removeListener(stateListener)
        super.onStop()
    }

    private fun bindViews() {
        tvStatusPill = findViewById(R.id.tvStatusPill)
        btnPower = findViewById(R.id.btnPower)
        bottomNav = findViewById(R.id.bottomNav)
        pageHome = findViewById(R.id.pageHome)
        pageTest = findViewById(R.id.pageTest)
        pageApps = findViewById(R.id.pageApps)
        pageWeb = findViewById(R.id.pageWeb)
        pageAdvanced = findViewById(R.id.pageAdvanced)

        tvErrorBanner = findViewById(R.id.tvErrorBanner)
        barPendingApply = findViewById(R.id.barPendingApply)
        tvStatUptime = findViewById(R.id.tvStatUptime)
        tvStatUptimeSub = findViewById(R.id.tvStatUptimeSub)
        tvStatTls = findViewById(R.id.tvStatTls)
        tvStatDns = findViewById(R.id.tvStatDns)
        tvStatDnsSub = findViewById(R.id.tvStatDnsSub)
        tvStatHttpQuic = findViewById(R.id.tvStatHttpQuic)
        spPreset = findViewById(R.id.spPreset)
        tvPresetDesc = findViewById(R.id.tvPresetDesc)
        btnModeVpn = findViewById(R.id.btnModeVpn)
        btnModeProxy = findViewById(R.id.btnModeProxy)
        rowProxyPort = findViewById(R.id.rowProxyPort)
        etProxyPort = findViewById(R.id.etProxyPort)
        swDns = findViewById(R.id.swDns)
        rowDohServer = findViewById(R.id.rowDohServer)
        spDoh = findViewById(R.id.spDoh)
        swHttp = findViewById(R.id.swHttp)
        swQuic = findViewById(R.id.swQuic)
        swOnlyListedDomains = findViewById(R.id.swOnlyListedDomains)
        swStartOnBoot = findViewById(R.id.swStartOnBoot)

        etTestUrls = findViewById(R.id.etTestUrls)
        btnStartTest = findViewById(R.id.btnStartTest)
        btnStopTest = findViewById(R.id.btnStopTest)
        pbTesting = findViewById(R.id.pbTesting)
        tvTestProgress = findViewById(R.id.tvTestProgress)
        cardTestResults = findViewById(R.id.cardTestResults)
        boxTestRows = findViewById(R.id.boxTestRows)
        btnApplyBest = findViewById(R.id.btnApplyBest)

        btnAppsExcludeMode = findViewById(R.id.btnAppsExcludeMode)
        btnAppsIncludeMode = findViewById(R.id.btnAppsIncludeMode)
        btnAppsQuickPick = findViewById(R.id.btnAppsQuickPick)
        tvAppsHelp = findViewById(R.id.tvAppsHelp)
        etSearchApps = findViewById(R.id.etSearchApps)
        tvAppsCount = findViewById(R.id.tvAppsCount)

        btnWebAllExcept = findViewById(R.id.btnWebAllExcept)
        btnWebOnlyListed = findViewById(R.id.btnWebOnlyListed)
        tvWebHelp = findViewById(R.id.tvWebHelp)
        btnWebRestore = findViewById(R.id.btnWebRestore)
        tvWebCount = findViewById(R.id.tvWebCount)
        etDomainList = findViewById(R.id.etDomainList)

        btnSubAdvanced = findViewById(R.id.btnSubAdvanced)
        btnSubLog = findViewById(R.id.btnSubLog)
        boxSubAdvanced = findViewById(R.id.boxSubAdvanced)
        boxSubLog = findViewById(R.id.boxSubLog)
        tvAdvStatus = findViewById(R.id.tvAdvStatus)
        btnAdvToggleCustom = findViewById(R.id.btnAdvToggleCustom)
        btnAdvCopyPreset = findViewById(R.id.btnAdvCopyPreset)
        swTlsRec = findViewById(R.id.swTlsRec)
        tvSplitFirstLabel = findViewById(R.id.tvSplitFirstLabel)
        sbSplitFirst = findViewById(R.id.sbSplitFirst)
        swSplitSni = findViewById(R.id.swSplitSni)
        tvSniCutsLabel = findViewById(R.id.tvSniCutsLabel)
        sbSniCuts = findViewById(R.id.sbSniCuts)
        swDisorder = findViewById(R.id.swDisorder)
        tvDisorderTtlLabel = findViewById(R.id.tvDisorderTtlLabel)
        sbDisorderTtl = findViewById(R.id.sbDisorderTtl)
        swOob = findViewById(R.id.swOob)
        swFake = findViewById(R.id.swFake)
        tvFakeTtlLabel = findViewById(R.id.tvFakeTtlLabel)
        sbFakeTtl = findViewById(R.id.sbFakeTtl)
        etFakeSni = findViewById(R.id.etFakeSni)
        swHttpCase = findViewById(R.id.swHttpCase)
        swHttpSpace = findViewById(R.id.swHttpSpace)
        swHttpSplit = findViewById(R.id.swHttpSplit)
        tvLogCount = findViewById(R.id.tvLogCount)
        tvLogBody = findViewById(R.id.tvLogBody)
        svLogs = findViewById(R.id.svLogs)

        val rv = findViewById<RecyclerView>(R.id.rvApps)
        rv.layoutManager = LinearLayoutManager(this)
        appAdapter = AppListAdapter { pkg, checked ->
            val updated = if (cfg.onlySelectedApps) {
                val next = cfg.selectedApps.toMutableSet()
                if (checked) next.add(pkg) else next.remove(pkg)
                cfg.copy(selectedApps = next)
            } else {
                val next = cfg.excludedApps.toMutableSet()
                if (checked) next.add(pkg) else next.remove(pkg)
                cfg.copy(excludedApps = next)
            }
            saveConfig(updated)
            refreshAppsUi()
        }
        rv.adapter = appAdapter
    }

    private fun setupSpinners() {
        val presetNames = Defaults.PRESETS.map { it.name } + "7. Tự thiết lập (Nâng cao)"
        val presetAdapter = ArrayAdapter(this, R.layout.spinner_item, presetNames)
        presetAdapter.setDropDownViewResource(R.layout.spinner_dropdown_item)
        spPreset.adapter = presetAdapter

        val dohNames = Defaults.DOH_SERVERS.map { it.name }
        val dohAdapter = ArrayAdapter(this, R.layout.spinner_item, dohNames)
        dohAdapter.setDropDownViewResource(R.layout.spinner_dropdown_item)
        spDoh.adapter = dohAdapter
    }

    private fun setupListeners() {
        btnPower.setOnClickListener {
            if (AppState.running.get()) {
                stopActiveService()
            } else {
                requestStartService()
            }
        }

        findViewById<View>(R.id.btnApplyNow).setOnClickListener {
            requestStartService()
        }

        findViewById<View>(R.id.btnQuickAutoTest).setOnClickListener {
            bottomNav.selectedItemId = R.id.nav_test
        }

        bottomNav.setOnItemSelectedListener { item ->
            pageHome.visibility = if (item.itemId == R.id.nav_home) View.VISIBLE else View.GONE
            pageTest.visibility = if (item.itemId == R.id.nav_test) View.VISIBLE else View.GONE
            pageApps.visibility = if (item.itemId == R.id.nav_apps) View.VISIBLE else View.GONE
            pageWeb.visibility = if (item.itemId == R.id.nav_web) View.VISIBLE else View.GONE
            pageAdvanced.visibility = if (item.itemId == R.id.nav_advanced) View.VISIBLE else View.GONE
            if (item.itemId == R.id.nav_apps && !appsLoaded) {
                loadInstalledAppsAsync()
            }
            if (item.itemId == R.id.nav_advanced) {
                refreshLogsUi()
            }
            true
        }

        spPreset.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                if (suppressUiEvents) return
                if (pos < Defaults.CUSTOM_INDEX) lastPresetBeforeCustom = pos
                if (cfg.preset != pos) {
                    saveConfig(cfg.copy(preset = pos))
                    updatePresetDescription()
                    refreshAdvancedHeader()
                }
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        btnModeVpn.setOnClickListener {
            if (cfg.mode != AppMode.VPN) {
                saveConfig(cfg.copy(mode = AppMode.VPN))
                refreshModeButtons()
            }
        }
        btnModeProxy.setOnClickListener {
            if (cfg.mode != AppMode.PROXY) {
                saveConfig(cfg.copy(mode = AppMode.PROXY))
                refreshModeButtons()
            }
        }
        etProxyPort.addTextChangedListener(simpleWatcher { s ->
            val p = s.toIntOrNull()
            if (p != null && p in 1024..65535 && p != cfg.proxyPort) {
                saveConfig(cfg.copy(proxyPort = p))
            }
        })
        findViewById<View>(R.id.btnCopyProxy).setOnClickListener {
            val addr = "127.0.0.1:${cfg.proxyPort}"
            copyToClipboard("VNBYEDPI SOCKS5", addr)
            Toast.makeText(this, "Đã sao chép $addr", Toast.LENGTH_SHORT).show()
        }

        swDns.setOnCheckedChangeListener { _, checked ->
            if (suppressUiEvents) return@setOnCheckedChangeListener
            saveConfig(cfg.copy(dnsEnabled = checked))
            rowDohServer.visibility = if (checked) View.VISIBLE else View.GONE
        }
        spDoh.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, v: View?, pos: Int, id: Long) {
                if (suppressUiEvents) return
                if (cfg.dnsServer != pos) saveConfig(cfg.copy(dnsServer = pos))
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
        swHttp.setOnCheckedChangeListener { _, c -> if (!suppressUiEvents) saveConfig(cfg.copy(httpEnabled = c)) }
        swQuic.setOnCheckedChangeListener { _, c -> if (!suppressUiEvents) saveConfig(cfg.copy(quicBlock = c)) }
        swOnlyListedDomains.setOnCheckedChangeListener { _, c ->
            if (suppressUiEvents) return@setOnCheckedChangeListener
            saveConfig(cfg.copy(onlyListedDomains = c))
            refreshWebTab()
        }
        swStartOnBoot.setOnCheckedChangeListener { _, c -> if (!suppressUiEvents) saveConfig(cfg.copy(startOnBoot = c)) }

        // Tab Dò tự động
        findViewById<View>(R.id.btnUrlsSteam).setOnClickListener { setTestUrls(Defaults.URLS_STEAM) }
        findViewById<View>(R.id.btnUrlsDiscord).setOnClickListener { setTestUrls(Defaults.URLS_DISCORD) }
        findViewById<View>(R.id.btnUrlsBoth).setOnClickListener { setTestUrls(Defaults.URLS_STEAM_DISCORD) }
        etTestUrls.addTextChangedListener(simpleWatcher { s ->
            if (s != cfg.testUrls) saveConfig(cfg.copy(testUrls = s))
        })
        btnStartTest.setOnClickListener {
            if (AppState.running.get()) {
                stopActiveService()
            }
            AutoTester.start(cfg, cacheDir) {
                uiHandler.post { refreshTestUi() }
            }
        }
        btnStopTest.setOnClickListener { AutoTester.cancel() }
        btnApplyBest.setOnClickListener {
            val best = AutoTester.snapshot.best ?: return@setOnClickListener
            lastPresetBeforeCustom = best
            saveConfig(cfg.copy(preset = best))
            syncAllControlsFromConfig()
            bottomNav.selectedItemId = R.id.nav_home
            requestStartService()
        }

        // Tab Ứng dụng
        btnAppsExcludeMode.setOnClickListener {
            if (cfg.onlySelectedApps) {
                saveConfig(cfg.copy(onlySelectedApps = false))
                refreshAppsUi()
            }
        }
        btnAppsIncludeMode.setOnClickListener {
            if (!cfg.onlySelectedApps) {
                saveConfig(cfg.copy(onlySelectedApps = true))
                refreshAppsUi()
            }
        }
        etSearchApps.addTextChangedListener(simpleWatcher { q -> appAdapter.setFilter(q) })
        btnAppsQuickPick.setOnClickListener {
            if (cfg.onlySelectedApps) {
                val matching = installedApps.map { it.packageName }.filter { it in Defaults.QUICK_TARGET_PACKAGES }.toSet()
                saveConfig(cfg.copy(selectedApps = matching))
                refreshAppsUi()
                Toast.makeText(this, "Đã chọn ${matching.size} ứng dụng phổ biến", Toast.LENGTH_SHORT).show()
            } else {
                val installedSet = installedApps.map { it.packageName }.toSet()
                val matching = Defaults.DEFAULT_EXCLUDED_APPS.filter { it in installedSet }
                val merged = cfg.excludedApps + Defaults.DEFAULT_EXCLUDED_APPS
                saveConfig(cfg.copy(excludedApps = merged))
                refreshAppsUi()
                Toast.makeText(this, "Đã loại trừ ${matching.size} ứng dụng kén VPN trên máy", Toast.LENGTH_SHORT).show()
            }
        }
        findViewById<View>(R.id.btnAppsClear).setOnClickListener {
            val updated = if (cfg.onlySelectedApps) cfg.copy(selectedApps = emptySet()) else cfg.copy(excludedApps = emptySet())
            saveConfig(updated)
            refreshAppsUi()
        }

        // Tab Trang web
        btnWebAllExcept.setOnClickListener {
            if (cfg.onlyListedDomains) {
                saveConfig(cfg.copy(onlyListedDomains = false))
                refreshWebTab()
                syncHomeOnlyListedSwitch()
            }
        }
        btnWebOnlyListed.setOnClickListener {
            if (!cfg.onlyListedDomains) {
                saveConfig(cfg.copy(onlyListedDomains = true))
                refreshWebTab()
                syncHomeOnlyListedSwitch()
            }
        }
        btnWebRestore.setOnClickListener {
            val updated = if (cfg.onlyListedDomains) {
                cfg.copy(hostList = Defaults.DEFAULT_HOSTS)
            } else {
                cfg.copy(excludeList = Defaults.DEFAULT_EXCLUDES)
            }
            saveConfig(updated)
            refreshWebTab()
        }
        etDomainList.addTextChangedListener(simpleWatcher { text ->
            if (cfg.onlyListedDomains) {
                if (text != cfg.hostList) {
                    saveConfig(cfg.copy(hostList = text))
                    tvWebCount.text = "${cfg.hostCount()} trang"
                }
            } else {
                if (text != cfg.excludeList) {
                    saveConfig(cfg.copy(excludeList = text))
                    tvWebCount.text = "${cfg.excludeCount()} ngoại lệ"
                }
            }
        })

        // Tab Nâng cao / Nhật ký
        btnSubAdvanced.setOnClickListener { switchAdvancedSubTab(showLog = false) }
        btnSubLog.setOnClickListener { switchAdvancedSubTab(showLog = true) }

        btnAdvToggleCustom.setOnClickListener {
            val nextPreset = if (cfg.preset >= Defaults.CUSTOM_INDEX) {
                lastPresetBeforeCustom.coerceIn(0, Defaults.PRESETS.lastIndex)
            } else {
                Defaults.CUSTOM_INDEX
            }
            saveConfig(cfg.copy(preset = nextPreset))
            syncAllControlsFromConfig()
        }
        btnAdvCopyPreset.setOnClickListener {
            val src = if (cfg.preset >= Defaults.CUSTOM_INDEX) Strategy() else cfg.strategy()
            saveConfig(cfg.copy(custom = src))
            syncAdvancedFieldsFromConfig()
        }

        swTlsRec.setOnCheckedChangeListener { _, c -> updateCustom { it.copy(tlsRecSplit = c) } }
        sbSplitFirst.setOnSeekBarChangeListener(seekWatcher { p ->
            tvSplitFirstLabel.text = "Chia tại byte đầu (0 = tắt): $p"
            updateCustom { it.copy(splitFirst = p) }
        })
        swSplitSni.setOnCheckedChangeListener { _, c ->
            sbSniCuts.isEnabled = c
            updateCustom { it.copy(splitSni = c) }
        }
        sbSniCuts.setOnSeekBarChangeListener(seekWatcher { p ->
            val v = p + 1
            tvSniCutsLabel.text = "Số nhát chia trong SNI: $v"
            updateCustom { it.copy(sniCuts = v) }
        })
        swDisorder.setOnCheckedChangeListener { _, c ->
            sbDisorderTtl.isEnabled = c
            updateCustom { it.copy(disorder = c) }
        }
        sbDisorderTtl.setOnSeekBarChangeListener(seekWatcher { p ->
            val v = p + 1
            tvDisorderTtlLabel.text = "TTL mảnh đảo: $v"
            updateCustom { it.copy(disorderTtl = v) }
        })
        swOob.setOnCheckedChangeListener { _, c -> updateCustom { it.copy(oob = c) } }
        swFake.setOnCheckedChangeListener { _, c ->
            sbFakeTtl.isEnabled = c
            etFakeSni.isEnabled = c
            updateCustom { it.copy(fake = c) }
        }
        sbFakeTtl.setOnSeekBarChangeListener(seekWatcher { p ->
            val v = p + 1
            tvFakeTtlLabel.text = "TTL gói mồi: $v"
            updateCustom { it.copy(fakeTtl = v) }
        })
        etFakeSni.addTextChangedListener(simpleWatcher { s ->
            if (s != cfg.custom.fakeSni) updateCustom { it.copy(fakeSni = s) }
        })
        swHttpCase.setOnCheckedChangeListener { _, c -> updateCustom { it.copy(httpHostCase = c) } }
        swHttpSpace.setOnCheckedChangeListener { _, c -> updateCustom { it.copy(httpRemoveSpace = c) } }
        swHttpSplit.setOnCheckedChangeListener { _, c -> updateCustom { it.copy(httpSplit = c) } }

        findViewById<View>(R.id.btnCopyLog).setOnClickListener {
            val txt = AppState.logsSnapshot().joinToString("\n")
            copyToClipboard("VNBYEDPI Log", txt)
            Toast.makeText(this, "Đã sao chép nhật ký", Toast.LENGTH_SHORT).show()
        }
        findViewById<View>(R.id.btnClearLog).setOnClickListener {
            AppState.clearLogs()
            lastRenderedLogSeq = -1L
            refreshLogsUi()
        }
    }

    private fun updateCustom(transform: (Strategy) -> Strategy) {
        if (suppressUiEvents) return
        saveConfig(cfg.copy(custom = transform(cfg.custom)))
    }

    private fun saveConfig(next: Config) {
        cfg = next
        ConfigStore.save(this, cfg)
        refreshPendingBanner()
    }

    private fun setTestUrls(urls: String) {
        saveConfig(cfg.copy(testUrls = urls))
        suppressUiEvents = true
        etTestUrls.setText(urls)
        suppressUiEvents = false
    }

    private fun requestStartService() {
        ConfigStore.save(this, cfg)
        if (cfg.mode == AppMode.PROXY) {
            // Dừng VPN nếu trước đó đang bật chế độ VPN
            if (AppState.running.get() && AppState.activeMode == AppMode.VPN) {
                startService(Intent(this, VnByeDpiVpnService::class.java).setAction(VnByeDpiVpnService.ACTION_STOP))
            }
            startActiveService()
            return
        }

        if (AppState.running.get() && AppState.activeMode == AppMode.PROXY) {
            startService(Intent(this, ProxyForegroundService::class.java).setAction(ProxyForegroundService.ACTION_STOP))
        }
        val prep = VpnService.prepare(this)
        if (prep != null) {
            vpnPermLauncher.launch(prep)
        } else {
            startActiveService()
        }
    }

    private fun startActiveService() {
        if (cfg.mode == AppMode.VPN) {
            ContextCompat.startForegroundService(
                this,
                Intent(this, VnByeDpiVpnService::class.java).setAction(VnByeDpiVpnService.ACTION_START)
            )
        } else {
            ContextCompat.startForegroundService(
                this,
                Intent(this, ProxyForegroundService::class.java).setAction(ProxyForegroundService.ACTION_START)
            )
        }
    }

    private fun stopActiveService() {
        if (AppState.activeMode == AppMode.VPN) {
            startService(Intent(this, VnByeDpiVpnService::class.java).setAction(VnByeDpiVpnService.ACTION_STOP))
        } else {
            startService(Intent(this, ProxyForegroundService::class.java).setAction(ProxyForegroundService.ACTION_STOP))
        }
    }

    private fun syncAllControlsFromConfig() {
        suppressUiEvents = true
        spPreset.setSelection(cfg.preset.coerceIn(0, Defaults.CUSTOM_INDEX), false)
        spDoh.setSelection(cfg.dnsServer.coerceIn(0, Defaults.DOH_SERVERS.lastIndex), false)
        swDns.isChecked = cfg.dnsEnabled
        rowDohServer.visibility = if (cfg.dnsEnabled) View.VISIBLE else View.GONE
        swHttp.isChecked = cfg.httpEnabled
        swQuic.isChecked = cfg.quicBlock
        swOnlyListedDomains.isChecked = cfg.onlyListedDomains
        swStartOnBoot.isChecked = cfg.startOnBoot
        etProxyPort.setText(cfg.proxyPort.toString())
        etTestUrls.setText(cfg.testUrls)
        suppressUiEvents = false

        updatePresetDescription()
        refreshModeButtons()
        refreshAppsUi()
        refreshWebTab()
        syncAdvancedFieldsFromConfig()
        switchAdvancedSubTab(showLog = false)
    }

    private fun syncHomeOnlyListedSwitch() {
        suppressUiEvents = true
        swOnlyListedDomains.isChecked = cfg.onlyListedDomains
        suppressUiEvents = false
    }

    private fun syncAdvancedFieldsFromConfig() {
        suppressUiEvents = true
        val c = cfg.custom
        swTlsRec.isChecked = c.tlsRecSplit
        sbSplitFirst.progress = c.splitFirst.coerceIn(0, 40)
        tvSplitFirstLabel.text = "Chia tại byte đầu (0 = tắt): ${c.splitFirst}"
        swSplitSni.isChecked = c.splitSni
        sbSniCuts.isEnabled = c.splitSni
        sbSniCuts.progress = (c.sniCuts - 1).coerceIn(0, 3)
        tvSniCutsLabel.text = "Số nhát chia trong SNI: ${c.sniCuts}"
        swDisorder.isChecked = c.disorder
        sbDisorderTtl.isEnabled = c.disorder
        sbDisorderTtl.progress = (c.disorderTtl - 1).coerceIn(0, 7)
        tvDisorderTtlLabel.text = "TTL mảnh đảo: ${c.disorderTtl}"
        swOob.isChecked = c.oob
        swFake.isChecked = c.fake
        sbFakeTtl.isEnabled = c.fake
        etFakeSni.isEnabled = c.fake
        sbFakeTtl.progress = (c.fakeTtl - 1).coerceIn(0, 9)
        tvFakeTtlLabel.text = "TTL gói mồi: ${c.fakeTtl}"
        etFakeSni.setText(c.fakeSni)
        swHttpCase.isChecked = c.httpHostCase
        swHttpSpace.isChecked = c.httpRemoveSpace
        swHttpSplit.isChecked = c.httpSplit
        suppressUiEvents = false
        refreshAdvancedHeader()
    }

    private fun updatePresetDescription() {
        tvPresetDesc.text = if (cfg.preset >= Defaults.CUSTOM_INDEX) {
            "Đang dùng các thông số chi tiết ở mục Nâng cao."
        } else {
            Defaults.PRESETS.getOrNull(cfg.preset)?.desc ?: ""
        }
    }

    private fun refreshModeButtons() {
        val isVpn = cfg.mode == AppMode.VPN
        styleSegmentButton(btnModeVpn, isVpn)
        styleSegmentButton(btnModeProxy, !isVpn)
        rowProxyPort.visibility = if (isVpn) View.GONE else View.VISIBLE
    }

    private fun refreshAppsUi() {
        val includeMode = cfg.onlySelectedApps
        styleSegmentButton(btnAppsExcludeMode, !includeMode)
        styleSegmentButton(btnAppsIncludeMode, includeMode)
        tvAppsHelp.text = if (includeMode) {
            "Chỉ áp dụng vượt chặn cho các ứng dụng được đánh dấu bên dưới (trò chơi & ứng dụng khác đi thẳng mạng gốc)."
        } else {
            "Áp dụng cho mọi ứng dụng, trừ các ứng dụng đánh dấu bên dưới. Nếu app nào không vào được hoặc báo phát hiện VPN, hãy đánh dấu để cho đi thẳng mạng gốc."
        }
        btnAppsQuickPick.text = if (includeMode) "Chọn Steam / Discord / Web" else "Loại trừ app kén VPN"
        val activeSet = if (includeMode) cfg.selectedApps else cfg.excludedApps
        val count = if (installedApps.isNotEmpty()) {
            val installedSet = installedApps.map { it.packageName }.toSet()
            activeSet.count { it in installedSet }
        } else {
            activeSet.size
        }
        tvAppsCount.text = "$count đã chọn"
        appAdapter.updateSelection(activeSet)
    }

    private fun refreshWebTab() {
        val onlyListed = cfg.onlyListedDomains
        styleSegmentButton(btnWebAllExcept, !onlyListed)
        styleSegmentButton(btnWebOnlyListed, onlyListed)
        tvWebHelp.text = if (onlyListed) {
            "Chỉ vượt chặn cho các tên miền dưới đây (mỗi dòng 1 địa chỉ, tự khớp tên miền con, # là ghi chú)."
        } else {
            "Bỏ qua không can thiệp vào các tên miền dưới đây để tránh lỗi ngân hàng, cổng dịch vụ công (# là ghi chú)."
        }
        btnWebRestore.text = if (onlyListed) "Khôi phục mặc định (Steam, Discord)" else "Khôi phục mặc định (Ngân hàng, .gov.vn)"
        tvWebCount.text = if (onlyListed) "${cfg.hostCount()} trang" else "${cfg.excludeCount()} ngoại lệ"
        suppressUiEvents = true
        val wanted = if (onlyListed) cfg.hostList else cfg.excludeList
        if (etDomainList.text.toString() != wanted) {
            etDomainList.setText(wanted)
        }
        suppressUiEvents = false
    }

    private fun refreshAdvancedHeader() {
        val isCustom = cfg.preset >= Defaults.CUSTOM_INDEX
        if (isCustom) {
            tvAdvStatus.text = "● Đang bật chế độ Tự thiết lập"
            tvAdvStatus.setTextColor(getColor(R.color.green))
            btnAdvToggleCustom.text = "Tắt (về chế độ có sẵn)"
            btnAdvToggleCustom.backgroundTintList = ColorStateList.valueOf(getColor(R.color.crimson_soft))
            btnAdvToggleCustom.setTextColor(getColor(R.color.crimson_text))
            btnAdvCopyPreset.text = "Khôi phục mặc định"
        } else {
            tvAdvStatus.text = "Đang dùng: ${cfg.strategyName()}"
            tvAdvStatus.setTextColor(getColor(R.color.text_muted))
            btnAdvToggleCustom.text = "Bật Tự thiết lập"
            btnAdvToggleCustom.backgroundTintList = ColorStateList.valueOf(getColor(R.color.crimson))
            btnAdvToggleCustom.setTextColor(getColor(android.R.color.white))
            btnAdvCopyPreset.text = "Chép chế độ hiện tại"
        }
    }

    private fun switchAdvancedSubTab(showLog: Boolean) {
        styleSegmentButton(btnSubAdvanced, !showLog)
        styleSegmentButton(btnSubLog, showLog)
        boxSubAdvanced.visibility = if (showLog) View.GONE else View.VISIBLE
        boxSubLog.visibility = if (showLog) View.VISIBLE else View.GONE
        if (showLog) refreshLogsUi()
    }

    private fun styleSegmentButton(btn: MaterialButton, active: Boolean) {
        if (active) {
            btn.backgroundTintList = ColorStateList.valueOf(getColor(R.color.crimson_soft))
            btn.strokeColor = ColorStateList.valueOf(getColor(R.color.crimson))
            btn.strokeWidth = dp(1)
            btn.setTextColor(getColor(android.R.color.white))
        } else {
            btn.backgroundTintList = ColorStateList.valueOf(getColor(R.color.input_bg))
            btn.strokeColor = ColorStateList.valueOf(getColor(R.color.card_border))
            btn.strokeWidth = dp(1)
            btn.setTextColor(getColor(R.color.text_muted))
        }
    }

    private fun refreshRuntimeUi() {
        val on = AppState.running.get()
        val testing = AppState.testing.get()

        btnPower.isEnabled = !testing
        if (on) {
            btnPower.text = "TẮT"
            btnPower.backgroundTintList = ColorStateList.valueOf(getColor(R.color.crimson_soft))
            btnPower.strokeColor = ColorStateList.valueOf(getColor(R.color.crimson))
            btnPower.strokeWidth = dp(1)
            btnPower.setTextColor(getColor(R.color.crimson_text))

            val modeTag = if (AppState.activeMode == AppMode.PROXY) "SOCKS5 :${AppState.appliedConfig?.proxyPort ?: cfg.proxyPort}" else "Đang bật"
            tvStatusPill.text = "● $modeTag"
            tvStatusPill.setTextColor(getColor(R.color.green))
            tvStatusPill.setBackgroundResource(R.drawable.bg_pill_on)
        } else {
            btnPower.text = "BẬT"
            btnPower.backgroundTintList = ColorStateList.valueOf(getColor(R.color.crimson))
            btnPower.strokeWidth = 0
            btnPower.setTextColor(getColor(android.R.color.white))

            tvStatusPill.text = "● Đang tắt"
            tvStatusPill.setTextColor(getColor(R.color.text_muted))
            tvStatusPill.setBackgroundResource(R.drawable.bg_pill_off)
        }

        val err = AppState.lastError
        if (err != null) {
            tvErrorBanner.text = "⚠  $err"
            tvErrorBanner.visibility = View.VISIBLE
        } else {
            tvErrorBanner.visibility = View.GONE
        }

        refreshPendingBanner()
        refreshStatsOnly()
    }

    private fun refreshPendingBanner() {
        val on = AppState.running.get()
        val applied = AppState.appliedConfig
        barPendingApply.visibility = if (on && applied != null && applied != cfg) View.VISIBLE else View.GONE
    }

    private fun refreshStatsOnly() {
        val on = AppState.running.get()
        val up = AppState.uptimeSecs()
        tvStatUptime.text = String.format("%02d:%02d:%02d", up / 3600, (up / 60) % 60, up % 60)
        tvStatUptime.setTextColor(getColor(if (on) R.color.green else R.color.text_muted))
        tvStatUptimeSub.text = if (on) "đang hoạt động" else "chưa bật"

        tvStatTls.text = AppState.tlsCount.get().toString()
        val dnsOk = AppState.dnsOkCount.get()
        val dnsCache = AppState.dnsCachedCount.get()
        val dnsFail = AppState.dnsFailCount.get()
        tvStatDns.text = dnsOk.toString()
        tvStatDnsSub.text = if (dnsFail > 0) "$dnsCache cache · $dnsFail lỗi" else "$dnsCache từ bộ nhớ đệm"
        tvStatHttpQuic.text = "${AppState.httpCount.get()} / ${AppState.quicCount.get()}"
    }

    private fun refreshTestUi() {
        val s = AutoTester.snapshot
        btnStartTest.isEnabled = !s.running
        etTestUrls.isEnabled = !s.running
        btnStopTest.visibility = if (s.running) View.VISIBLE else View.GONE
        pbTesting.visibility = if (s.running) View.VISIBLE else View.GONE
        tvTestProgress.visibility = if (s.progress.isNotEmpty()) View.VISIBLE else View.GONE
        tvTestProgress.text = s.progress

        if (s.results.isEmpty()) {
            cardTestResults.visibility = View.GONE
        } else {
            cardTestResults.visibility = View.VISIBLE
            boxTestRows.removeAllViews()
            for (r in s.results) {
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(0, dp(6), 0, dp(6))
                }
                val top = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                }
                val isBest = r.preset != null && r.preset == s.best
                val title = TextView(this).apply {
                    text = if (isBest) "${r.name}  ★" else r.name
                    setTextColor(getColor(if (isBest) R.color.gold else R.color.text_primary))
                    textSize = 13f
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
                val scoreColor = when {
                    r.ok == r.total && r.total > 0 -> R.color.green
                    r.ok > 0 -> R.color.gold
                    else -> R.color.crimson_text
                }
                val score = TextView(this).apply {
                    val msTxt = if (r.ok > 0) " · ${r.avgMs} ms" else ""
                    text = "${r.ok}/${r.total}$msTxt"
                    setTextColor(getColor(scoreColor))
                    textSize = 13f
                }
                top.addView(title)
                top.addView(score)
                row.addView(top)
                if (r.note.isNotEmpty()) {
                    row.addView(TextView(this).apply {
                        text = r.note
                        setTextColor(getColor(R.color.text_muted))
                        textSize = 11.5f
                    })
                }
                boxTestRows.addView(row)
                boxTestRows.addView(View(this).apply {
                    layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 1)
                    setBackgroundColor(getColor(R.color.card_border))
                })
            }
            if (s.finished && s.best != null) {
                btnApplyBest.visibility = View.VISIBLE
                btnApplyBest.text = "Áp dụng \"${Defaults.PRESETS[s.best].name}\" và BẬT"
            } else {
                btnApplyBest.visibility = View.GONE
            }
        }
        refreshRuntimeUi()
    }

    private fun refreshLogsUi() {
        val seq = AppState.logSeq.get()
        if (seq == lastRenderedLogSeq) return
        lastRenderedLogSeq = seq
        val lines = AppState.logsSnapshot()
        tvLogCount.text = "${lines.size} dòng"
        tvLogBody.text = if (lines.isEmpty()) "Chưa có nhật ký nào." else lines.joinToString("\n")
        svLogs.post { svLogs.fullScroll(View.FOCUS_DOWN) }
    }

    private fun loadInstalledAppsAsync() {
        appsLoaded = true
        Thread({
            val pm = packageManager
            val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .filter { info ->
                    info.packageName != packageName &&
                        ((info.flags and ApplicationInfo.FLAG_SYSTEM) == 0 || pm.getLaunchIntentForPackage(info.packageName) != null)
                }
                .map { info ->
                    InstalledApp(
                        label = pm.getApplicationLabel(info).toString(),
                        packageName = info.packageName,
                        icon = runCatching { pm.getApplicationIcon(info) }.getOrNull()
                    )
                }
            uiHandler.post {
                installedApps = apps
                val activeSet = if (cfg.onlySelectedApps) cfg.selectedApps else cfg.excludedApps
                appAdapter.setApps(apps, activeSet)
                refreshAppsUi()
            }
        }, "vnbyedpi-apps").apply {
            isDaemon = true
            start()
        }
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(ClipboardManager::class.java) ?: return
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun simpleWatcher(onChanged: (String) -> Unit): TextWatcher = object : TextWatcher {
        override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
        override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
        override fun afterTextChanged(s: Editable?) {
            if (!suppressUiEvents) onChanged(s?.toString() ?: "")
        }
    }

    private fun seekWatcher(onChanged: (Int) -> Unit): SeekBar.OnSeekBarChangeListener =
        object : SeekBar.OnSeekBarChangeListener {
            override fun onProgressChanged(sb: SeekBar?, progress: Int, fromUser: Boolean) {
                if (fromUser && !suppressUiEvents) onChanged(progress)
            }
            override fun onStartTrackingTouch(sb: SeekBar?) {}
            override fun onStopTrackingTouch(sb: SeekBar?) {}
        }
}
