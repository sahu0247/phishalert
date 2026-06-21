document.addEventListener('DOMContentLoaded', () => {
    // API base URL configuration
    const API_BASE = window.location.origin;

    // Charts instances reference
    let scanChartInstance = null;
    let pieChartInstance = null;

    // Active state tracking
    let currentTab = 'dashboard';
    let logsData = [];
    let listsData = { whitelist: [], blacklist: [] };
    let currentLogsFilter = 'all';

    // Elements cache
    const tabButtons = document.querySelectorAll('.nav-btn');
    const tabContents = document.querySelectorAll('.tab-content');
    const tabTitle = document.getElementById('tab-title');
    const tabSubtitle = document.getElementById('tab-subtitle');
    const refreshBtn = document.getElementById('btn-refresh');

    // Tab Titles Map
    const tabMeta = {
        dashboard: { title: 'Security Dashboard', subtitle: 'Real-time web browsing threat analytics' },
        logs: { title: 'Activity Scan Logs', subtitle: 'Detailed chronological history of all scanned domains' },
        manager: { title: 'Domain Rules Manager', subtitle: 'Configure trusted whitelists and intercept blocklists' },
        report: { title: 'Report Security Threat', subtitle: 'Manually file a phishing or malicious website report' }
    };

    // Initialize SPA
    init();

    function init() {
        setupNavigation();
        setupEventListeners();
        fetchAllData();
        // Setup polling every 30 seconds
        setInterval(fetchAllData, 30000);
    }

    // -------------------------------------------------------------
    // NAVIGATION & EVENT LISTENERS
    // -------------------------------------------------------------
    function setupNavigation() {
        tabButtons.forEach(btn => {
            btn.addEventListener('click', () => {
                const targetTab = btn.getAttribute('data-tab');
                
                // Update buttons
                tabButtons.forEach(b => b.classList.remove('active'));
                btn.classList.add('active');

                // Update contents
                tabContents.forEach(content => {
                    content.classList.remove('active');
                    if (content.id === `tab-${targetTab}`) {
                        content.classList.add('active');
                    }
                });

                // Update headers
                currentTab = targetTab;
                tabTitle.textContent = tabMeta[targetTab].title;
                tabSubtitle.textContent = tabMeta[targetTab].subtitle;

                // Tab specific refresh actions
                if (targetTab === 'dashboard') {
                    renderCharts();
                }
            });
        });

        // Quick navigation link from dashboard card to logs
        document.getElementById('go-to-logs').addEventListener('click', () => {
            const logsBtn = document.querySelector('.nav-btn[data-tab="logs"]');
            if (logsBtn) logsBtn.click();
        });
    }

    function setupEventListeners() {
        refreshBtn.addEventListener('click', () => {
            refreshBtn.querySelector('i').classList.add('fa-spin');
            fetchAllData().finally(() => {
                setTimeout(() => {
                    refreshBtn.querySelector('i').classList.remove('fa-spin');
                }, 500);
            });
        });

        // Logs page search & filter
        document.getElementById('log-search').addEventListener('input', filterAndRenderLogs);
        
        document.querySelectorAll('.filter-btn').forEach(btn => {
            btn.addEventListener('click', (e) => {
                document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
                btn.classList.add('active');
                currentLogsFilter = btn.getAttribute('data-filter');
                filterAndRenderLogs();
            });
        });

        // Clear scan history
        document.getElementById('btn-clear-logs').addEventListener('click', () => {
            if (confirm('Are you sure you want to permanently clear the scan log history? This will reset dashboard statistics.')) {
                fetch(`${API_BASE}/api/logs`, { method: 'DELETE' })
                    .then(res => res.json())
                    .then(() => {
                        logsData = [];
                        fetchAllData();
                    });
            }
        });

        // Whitelist management
        document.getElementById('whitelist-form').addEventListener('submit', (e) => {
            e.preventDefault();
            const domainInput = document.getElementById('whitelist-domain');
            const reasonInput = document.getElementById('whitelist-reason');
            
            addDomainToList(domainInput.value, 'whitelist', reasonInput.value)
                .then(() => {
                    domainInput.value = '';
                    reasonInput.value = '';
                });
        });

        document.getElementById('whitelist-search').addEventListener('input', filterAndRenderWhitelist);

        // Blacklist management
        document.getElementById('blacklist-form').addEventListener('submit', (e) => {
            e.preventDefault();
            const domainInput = document.getElementById('blacklist-domain');
            const reasonInput = document.getElementById('blacklist-reason');
            
            addDomainToList(domainInput.value, 'blacklist', reasonInput.value)
                .then(() => {
                    domainInput.value = '';
                    reasonInput.value = '';
                });
        });

        document.getElementById('blacklist-search').addEventListener('input', filterAndRenderBlacklist);

        // Manual Threat Report Form
        const reportForm = document.getElementById('report-form');
        reportForm.addEventListener('submit', (e) => {
            e.preventDefault();
            const urlInput = document.getElementById('report-url');
            const reasonInput = document.getElementById('report-reason');
            const submitBtn = document.getElementById('btn-submit-report');
            const textEl = document.getElementById('submit-text');
            const spinnerEl = document.getElementById('submit-spinner');
            const alertContainer = document.getElementById('report-alert-container');

            // Show loading status
            submitBtn.disabled = true;
            textEl.classList.add('hidden');
            spinnerEl.classList.remove('hidden');
            alertContainer.innerHTML = '';

            fetch(`${API_BASE}/api/report`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    url: urlInput.value,
                    reason: reasonInput.value
                })
            })
            .then(async (res) => {
                const data = await res.json();
                if (!res.ok) throw new Error(data.detail || 'Failed to submit report');
                
                alertContainer.innerHTML = `
                    <div class="alert alert-success">
                        <i class="fa-solid fa-circle-check"></i> Report submitted successfully! <strong>${data.domain}</strong> has been added to the blacklist.
                    </div>
                `;
                
                urlInput.value = '';
                reasonInput.value = '';
                fetchAllData();
            })
            .catch(err => {
                alertContainer.innerHTML = `
                    <div class="alert alert-danger">
                        <i class="fa-solid fa-circle-xmark"></i> Error: ${err.message}
                    </div>
                `;
            })
            .finally(() => {
                submitBtn.disabled = false;
                textEl.classList.remove('hidden');
                spinnerEl.classList.add('hidden');
            });
        });
    }

    // -------------------------------------------------------------
    // DATA FETCHING REST CLIENTS
    // -------------------------------------------------------------
    async function fetchAllData() {
        try {
            await Promise.all([
                fetchStats(),
                fetchLogs(),
                fetchLists()
            ]);
        } catch (err) {
            console.error('Error fetching dashboard statistics:', err);
        }
    }

    function fetchStats() {
        return fetch(`${API_BASE}/api/stats`)
            .then(res => res.json())
            .then(data => {
                updateDashboardCounters(data);
                updateRecentThreats(data.daily_stats); // using simple daily scan trends
                updateTopScanned(data.top_scanned);
                window.lastStatsData = data; // Cache metrics for chart drawings
                if (currentTab === 'dashboard') {
                    renderCharts();
                }
            });
    }

    function fetchLogs() {
        return fetch(`${API_BASE}/api/logs`)
            .then(res => res.json())
            .then(data => {
                logsData = data;
                filterAndRenderLogs();
            });
    }

    function fetchLists() {
        return fetch(`${API_BASE}/api/lists`)
            .then(res => res.json())
            .then(data => {
                listsData = data;
                filterAndRenderWhitelist();
                filterAndRenderBlacklist();
            });
    }

    // -------------------------------------------------------------
    // RENDERING & INTERACTION CONTROLLER
    // -------------------------------------------------------------
    function updateDashboardCounters(data) {
        document.getElementById('stat-total-scans').textContent = data.total_scans.toLocaleString();
        document.getElementById('stat-dangerous').textContent = data.dangerous_scans.toLocaleString();
        document.getElementById('stat-suspicious').textContent = data.suspicious_scans.toLocaleString();
        document.getElementById('stat-safe').textContent = data.safe_scans.toLocaleString();
        document.getElementById('stat-reports').textContent = data.total_reports.toLocaleString();
    }

    function updateTopScanned(topScanned) {
        const listContainer = document.getElementById('top-domains-list');
        listContainer.innerHTML = '';

        if (!topScanned || topScanned.length === 0) {
            listContainer.innerHTML = '<li class="text-center font-muted">No domain records yet</li>';
            return;
        }

        topScanned.forEach(item => {
            const li = document.createElement('li');
            
            let statusColorClass = 'text-success';
            if (item.status === 'dangerous') statusColorClass = 'text-danger';
            if (item.status === 'suspicious') statusColorClass = 'text-warning';

            li.innerHTML = `
                <span class="domain-info ${statusColorClass}" title="${item.domain}">${item.domain}</span>
                <span class="domain-count-badge">${item.count} scans</span>
            `;
            listContainer.appendChild(li);
        });
    }

    function updateRecentThreats(dailyStats) {
        // Find high-risk scans directly from logs
        const highRiskLogs = logsData.filter(log => log.status === 'dangerous' || log.status === 'suspicious').slice(0, 5);
        const tbody = document.getElementById('recent-threats-tbody');
        tbody.innerHTML = '';

        if (highRiskLogs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="4" class="text-center font-muted">No threats detected recently</td></tr>';
            return;
        }

        highRiskLogs.forEach(log => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td class="font-weight-medium text-danger" title="${log.url}">${log.domain}</td>
                <td><span class="score-badge dangerous">${log.score.toFixed(2)}</span></td>
                <td><span class="status-badge ${log.status}">${log.status}</span></td>
                <td class="font-muted">${formatDate(log.created_at)}</td>
            `;
            tbody.appendChild(tr);
        });
    }

    function filterAndRenderLogs() {
        const query = document.getElementById('log-search').value.toLowerCase();
        const tbody = document.getElementById('logs-tbody');
        tbody.innerHTML = '';

        const filtered = logsData.filter(log => {
            const matchesSearch = log.url.toLowerCase().includes(query) || log.domain.toLowerCase().includes(query);
            const matchesFilter = currentLogsFilter === 'all' || log.status === currentLogsFilter;
            return matchesSearch && matchesFilter;
        });

        if (filtered.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="text-center font-muted">No scan logs match the current criteria</td></tr>';
            return;
        }

        filtered.forEach(log => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td style="max-width: 250px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${log.url}">
                    <a href="${log.url}" target="_blank" class="font-muted text-btn" style="text-decoration:none;">${log.url}</a>
                </td>
                <td><span class="status-badge ${log.status}">${log.status}</span></td>
                <td><span class="score-badge ${log.status}">${log.score.toFixed(2)}</span></td>
                <td class="font-muted" style="max-width: 300px; font-size:13px;" title="${log.reason}">${log.reason || 'None'}</td>
                <td class="font-muted">${formatDate(log.created_at)}</td>
                <td>
                    <button class="action-btn text-success" title="Add to Whitelist" onclick="window.quickManageDomain('${log.domain}', 'whitelist')">
                        <i class="fa-solid fa-shield-halved"></i>
                    </button>
                    <button class="action-btn text-danger margin-top-10" title="Block Domain" onclick="window.quickManageDomain('${log.domain}', 'blacklist')">
                        <i class="fa-solid fa-ban"></i>
                    </button>
                </td>
            `;
            tbody.appendChild(tr);
        });
    }

    function filterAndRenderWhitelist() {
        const query = document.getElementById('whitelist-search').value.toLowerCase();
        const tbody = document.getElementById('whitelist-tbody');
        tbody.innerHTML = '';

        const filtered = listsData.whitelist.filter(item => item.domain.toLowerCase().includes(query));
        document.getElementById('whitelist-count').textContent = listsData.whitelist.length;

        if (filtered.length === 0) {
            tbody.innerHTML = '<tr><td colspan="3" class="text-center font-muted">No whitelisted domains found</td></tr>';
            return;
        }

        filtered.forEach(item => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td class="text-success font-weight-medium">${item.domain}</td>
                <td class="font-muted">${item.reason || 'No reason specified'}</td>
                <td>
                    <button class="action-btn text-danger" title="Remove" onclick="window.deleteDomainRule(${item.id})">
                        <i class="fa-solid fa-trash-can"></i>
                    </button>
                </td>
            `;
            tbody.appendChild(tr);
        });
    }

    function filterAndRenderBlacklist() {
        const query = document.getElementById('blacklist-search').value.toLowerCase();
        const tbody = document.getElementById('blacklist-tbody');
        tbody.innerHTML = '';

        const filtered = listsData.blacklist.filter(item => item.domain.toLowerCase().includes(query));
        document.getElementById('blacklist-count').textContent = listsData.blacklist.length;

        if (filtered.length === 0) {
            tbody.innerHTML = '<tr><td colspan="3" class="text-center font-muted">No blacklisted domains found</td></tr>';
            return;
        }

        filtered.forEach(item => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td class="text-danger font-weight-medium">${item.domain}</td>
                <td class="font-muted">${item.reason || 'No reason specified'}</td>
                <td>
                    <button class="action-btn text-danger" title="Remove" onclick="window.deleteDomainRule(${item.id})">
                        <i class="fa-solid fa-trash-can"></i>
                    </button>
                </td>
            `;
            tbody.appendChild(tr);
        });
    }

    // Add domain list logic
    function addDomainToList(domain, listType, reason = '') {
        return fetch(`${API_BASE}/api/lists`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain, list_type: listType, reason })
        })
        .then(res => {
            if (!res.ok) throw new Error('Failed to update lists');
            return res.json();
        })
        .then(() => fetchLists())
        .catch(err => alert(err.message));
    }

    // Expose functions globally for dynamic action handlers in table rows
    window.deleteDomainRule = function(ruleId) {
        if (confirm('Are you sure you want to delete this rule?')) {
            fetch(`${API_BASE}/api/lists/${ruleId}`, { method: 'DELETE' })
                .then(res => res.json())
                .then(() => fetchLists());
        }
    };

    window.quickManageDomain = function(domain, listType) {
        const reason = listType === 'whitelist' ? 'Manually whitelisted from logs' : 'Manually blacklisted from logs';
        addDomainToList(domain, listType, reason);
    };

    // -------------------------------------------------------------
    // CHARTS RENDERING ENGINE (CHART.JS)
    // -------------------------------------------------------------
    function renderCharts() {
        const stats = window.lastStatsData;
        if (!stats) return;

        // 1. Scan Activity Line Chart
        const lineCtx = document.getElementById('scanActivityChart').getContext('2d');
        if (scanChartInstance) scanChartInstance.destroy();

        const dates = stats.daily_stats.map(d => d.date);
        const scans = stats.daily_stats.map(d => d.scans);
        const threats = stats.daily_stats.map(d => d.threats);

        scanChartInstance = new Chart(lineCtx, {
            type: 'line',
            data: {
                labels: dates,
                datasets: [
                    {
                        label: 'Total Web Checks',
                        data: scans,
                        borderColor: '#00d2ff',
                        backgroundColor: 'rgba(0, 210, 255, 0.05)',
                        borderWidth: 2,
                        tension: 0.3,
                        fill: true
                    },
                    {
                        label: 'Threats Intercepted',
                        data: threats,
                        borderColor: '#ef4444',
                        backgroundColor: 'rgba(239, 68, 68, 0.05)',
                        borderWidth: 2,
                        tension: 0.3,
                        fill: true
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        labels: { color: '#8292ab', font: { family: 'Outfit' } }
                    }
                },
                scales: {
                    x: {
                        grid: { color: 'rgba(255, 255, 255, 0.05)' },
                        ticks: { color: '#8292ab', font: { family: 'Outfit' } }
                    },
                    y: {
                        grid: { color: 'rgba(255, 255, 255, 0.05)' },
                        ticks: { color: '#8292ab', font: { family: 'Outfit' }, stepSize: 1 }
                    }
                }
            }
        });

        // 2. Threat Pie Chart
        const pieCtx = document.getElementById('threatPieChart').getContext('2d');
        if (pieChartInstance) pieChartInstance.destroy();

        pieChartInstance = new Chart(pieCtx, {
            type: 'doughnut',
            data: {
                labels: ['Safe', 'Suspicious', 'Dangerous'],
                datasets: [{
                    data: [stats.safe_scans, stats.suspicious_scans, stats.dangerous_scans],
                    backgroundColor: ['#10b981', '#f59e0b', '#ef4444'],
                    borderColor: 'rgba(14, 22, 37, 0.8)',
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: '70%',
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: { color: '#8292ab', font: { family: 'Outfit' } }
                    }
                }
            }
        });
    }

    // Helper: format timestamp string
    function formatDate(isoString) {
        try {
            const date = new Date(isoString);
            return date.toLocaleString('en-US', {
                month: 'short',
                day: 'numeric',
                hour: '2-digit',
                minute: '2-digit',
                second: '2-digit'
            });
        } catch {
            return isoString;
        }
    }
});
