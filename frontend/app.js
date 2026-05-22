// Application State
let activeTab = 'dashboard';
let activeModel = 'random_forest';
let latestAlertIdSeen = 0;
let modelMetrics = {};

// Chart instances
let attackChartInstance = null;
let protocolChartInstance = null;

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    setupTabNavigation();
    setupSimulatorControls();
    setupAlertControls();
    setupModelSelector();
    
    // Initial fetch of static and dynamic data
    fetchSimulatorConfig();
    fetchModelMetrics();
    updateAppStatus();
    updateTrafficHistory();
    updateAlerts();
    updateAnalytics();
    
    // Set intervals for live telemetry
    setInterval(updateAppStatus, 2000);
    setInterval(updateTrafficHistory, 1000);
    setInterval(updateAlerts, 2000);
    setInterval(updateAnalytics, 5000);
});

// 1. Navigation Logic
function setupTabNavigation() {
    const navItems = document.querySelectorAll('.nav-item');
    const tabContents = document.querySelectorAll('.tab-content');
    
    navItems.forEach(item => {
        item.addEventListener('click', (e) => {
            e.preventDefault();
            const tabId = item.getAttribute('data-tab');
            if (activeTab === tabId) return;
            
            // Toggle active menu class
            navItems.forEach(nav => nav.classList.remove('active'));
            item.classList.add('active');
            
            // Toggle active tab content
            tabContents.forEach(content => content.classList.remove('active'));
            const targetTab = document.getElementById(`tab-${tabId}`);
            targetTab.classList.add('active');
            
            activeTab = tabId;
            
            // Update Page Header Text
            const pageTitle = document.getElementById('page-title');
            const pageDesc = document.getElementById('page-desc');
            
            if (tabId === 'dashboard') {
                pageTitle.textContent = 'Security Overview';
                pageDesc.textContent = 'Real-time threat monitoring and machine learning classification metrics.';
            } else if (tabId === 'analytics') {
                pageTitle.textContent = 'Traffic Analytics';
                pageDesc.textContent = 'Aggregated network patterns and multi-dimensional security analytics.';
                // Resize charts on display to prevent rendering squish
                setTimeout(() => {
                    if (attackChartInstance) attackChartInstance.resize();
                    if (protocolChartInstance) protocolChartInstance.resize();
                }, 50);
            } else if (tabId === 'alerts') {
                pageTitle.textContent = 'Threat Console';
                pageDesc.textContent = 'Logged network anomalies and historical alerts database management.';
            } else if (tabId === 'models') {
                pageTitle.textContent = 'Machine Learning Engine';
                pageDesc.textContent = 'Review classification models, compare validation performance, and change engines.';
            }
        });
    });
}

// 2. Poll App Status (Uptime, general stats, loaded model)
async function updateAppStatus() {
    try {
        const response = await fetch('/api/status');
        const data = await response.json();
        
        // Update Uptime
        const uptimeSeconds = data.uptime_seconds;
        document.getElementById('uptime-val').textContent = formatSeconds(uptimeSeconds);
        
        // Update Metrics Counters
        const stats = data.stats;
        document.getElementById('stat-scanned').textContent = stats.total_scanned.toLocaleString();
        document.getElementById('stat-normal').textContent = stats.total_normal.toLocaleString();
        document.getElementById('stat-attacks').textContent = stats.total_attacks.toLocaleString();
        
        // Calculate and update percentages
        if (stats.total_scanned > 0) {
            const normalPercent = ((stats.total_normal / stats.total_scanned) * 100).toFixed(1);
            const attackPercent = ((stats.total_attacks / stats.total_scanned) * 100).toFixed(1);
            
            document.getElementById('stat-normal-percent').innerHTML = `<span>${normalPercent}% of total</span>`;
            document.getElementById('stat-attack-percent').innerHTML = `<span>${attackPercent}% of total</span>`;
        }
        
        // Update Active Model UI indicator
        activeModel = data.model_info.active_model;
        const prettyNames = {
            'random_forest': 'Random Forest',
            'decision_tree': 'Decision Tree',
            'svm': 'Support Vector Machine'
        };
        document.getElementById('header-active-model').textContent = prettyNames[activeModel] || activeModel;
        
        // Highlight active card on model config page
        updateActiveModelCard(activeModel);
        
        // Dynamically compute threat levels based on recent attacks
        updateThreatLevel(stats.total_attacks, stats.total_scanned);
        
    } catch (error) {
        console.error('Error fetching app status:', error);
    }
}

// Format seconds into HH:MM:SS
function formatSeconds(sec) {
    const hrs = Math.floor(sec / 3600).toString().padStart(2, '0');
    const mins = Math.floor((sec % 3600) / 60).toString().padStart(2, '0');
    const secs = (sec % 60).toString().padStart(2, '0');
    return `${hrs}:${mins}:${secs}`;
}

// Set System Threat Indicator UI
function updateThreatLevel(attacks, scanned) {
    const element = document.getElementById('header-threat-level');
    const txt = document.getElementById('threat-level-txt');
    
    // We judge threat level based on attacks count
    if (attacks === 0) {
        element.className = 'threat-level-indicator level-low';
        txt.textContent = 'SECURE';
        element.querySelector('i').className = 'fa-solid fa-shield-check';
    } else {
        // Find severity of the recent active alerts
        element.className = 'threat-level-indicator level-high';
        txt.textContent = 'THREAT DETECTED';
        element.querySelector('i').className = 'fa-solid fa-triangle-exclamation';
    }
}

// 3. Simulated live traffic logging
let cachedTraffic = [];
async function updateTrafficHistory() {
    try {
        const response = await fetch('/api/traffic-history');
        const packets = await response.json();
        
        if (packets.length === 0) return;
        
        const tbody = document.getElementById('packet-stream-body');
        
        // Identify new packets by comparing with cache
        // If cached traffic is empty, load all
        const lastCachedTimestamp = cachedTraffic.length > 0 ? cachedTraffic[cachedTraffic.length - 1].timestamp : null;
        
        let newPackets = [];
        if (!lastCachedTimestamp) {
            newPackets = packets.slice(-10); // Show last 10
        } else {
            // Find index of last cached packet
            const index = packets.findIndex(p => p.timestamp === lastCachedTimestamp && p.src_ip === cachedTraffic[cachedTraffic.length - 1].src_ip);
            if (index !== -1) {
                newPackets = packets.slice(index + 1);
            } else {
                newPackets = packets.slice(-5);
            }
        }
        
        if (newPackets.length > 0) {
            // Clear placeholder if any
            const placeholder = tbody.querySelector('.placeholder-row');
            if (placeholder) {
                tbody.innerHTML = '';
            }
            
            // Prepend new rows
            newPackets.forEach(p => {
                const tr = document.createElement('tr');
                tr.classList.add('packet-row-animate');
                
                // Set text styling class for predictions
                let badgeClass = 'normal';
                let rowGlowClass = '';
                if (p.prediction === 'DDoS') { badgeClass = 'ddos'; rowGlowClass = 'glow-red'; }
                else if (p.prediction === 'Port Scan') { badgeClass = 'portscan'; }
                else if (p.prediction === 'Brute Force') { badgeClass = 'bruteforce'; }
                
                tr.innerHTML = `
                    <td class="mono">${p.timestamp}</td>
                    <td><span class="badge ${p.protocol.toLowerCase()}">${p.protocol.toUpperCase()}</span></td>
                    <td class="mono">${p.src_ip}:${p.src_port}</td>
                    <td class="mono">${p.dst_ip}:${p.dst_port}</td>
                    <td><span class="mono">${p.service}</span></td>
                    <td><span class="badge ${badgeClass}">${p.prediction}</span></td>
                    <td class="mono">${(p.confidence * 100).toFixed(1)}%</td>
                `;
                
                tbody.insertBefore(tr, tbody.firstChild);
            });
            
            // Cap table display rows at 12
            while (tbody.children.length > 12) {
                tbody.removeChild(tbody.lastChild);
            }
            
            // Calculate Average Confidence of current visible stream
            let confidenceSum = 0;
            const rows = tbody.querySelectorAll('tr');
            rows.forEach(row => {
                const confCell = row.children[6];
                if (confCell) {
                    confidenceSum += parseFloat(confCell.textContent);
                }
            });
            const avgConf = (confidenceSum / rows.length).toFixed(1);
            document.getElementById('stat-avg-conf').textContent = `${avgConf}%`;
        }
        
        cachedTraffic = packets;
    } catch (error) {
        console.error('Error fetching traffic:', error);
    }
}

// 4. Simulator Injection Controls
let bgSimulationActive = false;

async function fetchSimulatorConfig() {
    try {
        const response = await fetch('/api/simulator/config');
        const data = await response.json();
        updateBgSimulationUI(data.background_attacks_enabled);
    } catch (err) {
        console.error('Error fetching simulator config:', err);
    }
}

function updateBgSimulationUI(enabled) {
    bgSimulationActive = enabled;
    const statusBadge = document.getElementById('bg-simulation-status');
    const toggleBtn = document.getElementById('btn-toggle-bg-simulation');
    
    if (!statusBadge || !toggleBtn) return;
    
    if (enabled) {
        statusBadge.textContent = 'ON';
        statusBadge.style.background = 'rgba(16, 185, 129, 0.15)';
        statusBadge.style.color = 'var(--accent-green)';
        statusBadge.style.borderColor = 'rgba(16, 185, 129, 0.25)';
        
        toggleBtn.innerHTML = '<i class="fa-solid fa-pause"></i> Disable Background Noise';
        toggleBtn.classList.remove('btn-secondary');
        toggleBtn.style.background = 'rgba(244, 63, 94, 0.1)';
        toggleBtn.style.color = 'var(--accent-red)';
        toggleBtn.style.border = '1px solid rgba(244, 63, 94, 0.2)';
    } else {
        statusBadge.textContent = 'OFF';
        statusBadge.style.background = 'rgba(100, 116, 139, 0.15)';
        statusBadge.style.color = 'var(--text-secondary)';
        statusBadge.style.borderColor = 'rgba(100, 116, 139, 0.25)';
        
        toggleBtn.innerHTML = '<i class="fa-solid fa-play"></i> Enable Background Noise';
        toggleBtn.style.background = 'rgba(255, 255, 255, 0.05)';
        toggleBtn.style.color = 'var(--text-primary)';
        toggleBtn.style.border = '1px solid var(--card-border)';
    }
}

function setupSimulatorControls() {
    const buttons = document.querySelectorAll('.attack-trigger-btn');
    const logsBox = document.getElementById('simulation-logs');
    
    buttons.forEach(btn => {
        btn.addEventListener('click', async () => {
            const attackType = btn.getAttribute('data-attack');
            
            try {
                const response = await fetch('/api/simulator/attack', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ attack_type: attackType })
                });
                const result = await response.json();
                
                if (result.success) {
                    addSimLogEntry('attack', `Injected payload containing [${attackType}] vector signatures.`);
                }
            } catch (err) {
                console.error(err);
            }
        });
    });

    const toggleBtn = document.getElementById('btn-toggle-bg-simulation');
    if (toggleBtn) {
        toggleBtn.addEventListener('click', async () => {
            const nextState = !bgSimulationActive;
            try {
                const response = await fetch('/api/simulator/config', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ background_attacks_enabled: nextState })
                });
                const data = await response.json();
                if (data.success) {
                    updateBgSimulationUI(data.config.background_attacks_enabled);
                    addSimLogEntry('system', `Background Threat Noise Engine set to [${data.config.background_attacks_enabled ? 'ENABLED' : 'DISABLED'}].`);
                }
            } catch (err) {
                console.error('Error toggling background simulation:', err);
            }
        });
    }
}

function addSimLogEntry(type, message) {
    const logsBox = document.getElementById('simulation-logs');
    const entry = document.createElement('div');
    entry.className = `log-entry ${type}`;
    
    const timeStr = new Date().toLocaleTimeString();
    entry.innerHTML = `<span class="log-time">[${timeStr}]</span> ${message}`;
    
    logsBox.appendChild(entry);
    logsBox.scrollTop = logsBox.scrollHeight;
}

// 5. Threat Logs Panel & DB System Alerts
async function updateAlerts() {
    try {
        const response = await fetch('/api/alerts');
        const alerts = await response.json();
        
        const tbody = document.getElementById('alerts-table-body');
        const badge = document.getElementById('sidebar-alert-badge');
        
        // Count active alerts
        const activeCount = alerts.filter(a => a.status === 'Active').length;
        if (activeCount > 0) {
            badge.textContent = activeCount;
            badge.style.display = 'inline-block';
        } else {
            badge.style.display = 'none';
        }
        
        // Process alerts table
        const severityFilter = document.getElementById('filter-severity').value;
        const attackFilter = document.getElementById('filter-attack').value;
        
        let filteredAlerts = alerts.filter(a => {
            const matchesSeverity = severityFilter === 'all' || a.severity === severityFilter;
            const matchesAttack = attackFilter === 'all' || a.attack_type === attackFilter;
            return matchesSeverity && matchesAttack;
        });
        
        if (filteredAlerts.length === 0) {
            tbody.innerHTML = `
                <tr class="placeholder-row">
                    <td colspan="11">System secure. No matching threats found in logs.</td>
                </tr>
            `;
            return;
        }
        
        tbody.innerHTML = '';
        filteredAlerts.forEach(a => {
            const tr = document.createElement('tr');
            if (a.status === 'Active') {
                tr.style.background = 'rgba(244, 63, 94, 0.03)';
            }
            
            const isDismissed = a.status === 'Acknowledged';
            const actionBtn = isDismissed 
                ? `<span class="text-muted"><i class="fa-solid fa-check"></i> Clean</span>`
                : `<button class="btn btn-secondary btn-sm" onclick="dismissAlert(${a.id})" style="padding: 0.2rem 0.5rem; font-size: 0.75rem;">Acknowledge</button>`;
                
            tr.innerHTML = `
                <td class="mono">${a.id}</td>
                <td class="mono">${a.timestamp}</td>
                <td class="mono">${a.src_ip}</td>
                <td class="mono">${a.dst_ip}</td>
                <td><span class="badge ${a.protocol.toLowerCase()}">${a.protocol.toUpperCase()}</span></td>
                <td class="mono">${a.service}</td>
                <td><span class="badge ${a.attack_type === 'DDoS' ? 'ddos' : a.attack_type === 'Port Scan' ? 'portscan' : 'bruteforce'}">${a.attack_type}</span></td>
                <td class="mono">${(a.confidence * 100).toFixed(0)}%</td>
                <td><span class="severity-badge ${a.severity}">${a.severity}</span></td>
                <td><span class="mono" style="font-size: 0.8rem; color: ${a.status === 'Active' ? 'var(--accent-red)' : 'var(--text-muted)'}">${a.status}</span></td>
                <td>${actionBtn}</td>
            `;
            tbody.appendChild(tr);
        });
        
        // Trigger Toast notifications on new active alerts
        if (alerts.length > 0) {
            const mostRecentAlert = alerts[0];
            if (mostRecentAlert.id > latestAlertIdSeen && mostRecentAlert.status === 'Active') {
                latestAlertIdSeen = mostRecentAlert.id;
                showDangerToast(mostRecentAlert.attack_type, mostRecentAlert.src_ip);
                addSimLogEntry('alert', `ALERT: System logged a [${mostRecentAlert.attack_type}] signature originating from ${mostRecentAlert.src_ip}.`);
            }
        }
    } catch (error) {
        console.error('Error fetching alerts:', error);
    }
}

async function dismissAlert(id) {
    try {
        const response = await fetch('/api/alerts/dismiss', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: id })
        });
        const data = await response.json();
        if (data.success) {
            updateAlerts();
            addSimLogEntry('system', `Dismissed/Acknowledged threat record ID: ${id}`);
        }
    } catch (e) {
        console.error(e);
    }
}

function setupAlertControls() {
    const dismissAllBtn = document.getElementById('dismiss-all-btn');
    if (dismissAllBtn) {
        dismissAllBtn.addEventListener('click', async () => {
            try {
                const response = await fetch('/api/alerts/dismiss', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ id: 'all' })
                });
                const data = await response.json();
                if (data.success) {
                    updateAlerts();
                    addSimLogEntry('system', 'Acknowledged all logged system threats.');
                }
            } catch (e) {
                console.error(e);
            }
        });
    }
    
    const clearAllBtn = document.getElementById('clear-all-btn');
    if (clearAllBtn) {
        clearAllBtn.addEventListener('click', async () => {
            if (!confirm('Are you sure you want to permanently clear all threat logs and reset live statistics?')) {
                return;
            }
            try {
                const response = await fetch('/api/alerts/clear', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' }
                });
                const data = await response.json();
                if (data.success) {
                    // Reset stats/UI immediately
                    document.getElementById('stat-scanned').textContent = '0';
                    document.getElementById('stat-normal').textContent = '0';
                    document.getElementById('stat-attacks').textContent = '0';
                    document.getElementById('stat-normal-percent').innerHTML = '<span>0%</span>';
                    document.getElementById('stat-attack-percent').innerHTML = '<span>0%</span>';
                    document.getElementById('stat-avg-conf').textContent = '0.0%';
                    document.getElementById('packet-stream-body').innerHTML = `
                        <tr class="placeholder-row">
                            <td colspan="7">Awaiting live connections...</td>
                        </tr>
                    `;
                    document.getElementById('alerts-table-body').innerHTML = `
                        <tr class="placeholder-row">
                            <td colspan="11">System secure. No threats detected in logs.</td>
                        </tr>
                    `;
                    
                    updateAlerts();
                    updateAnalytics();
                    addSimLogEntry('system', 'Cleared all logged database threats and reset system metrics.');
                }
            } catch (e) {
                console.error(e);
            }
        });
    }
    
    // Attach change events to filters
    const filterSeverity = document.getElementById('filter-severity');
    if (filterSeverity) filterSeverity.addEventListener('change', updateAlerts);
    
    const filterAttack = document.getElementById('filter-attack');
    if (filterAttack) filterAttack.addEventListener('change', updateAlerts);
}

// Display Toast alert
function showDangerToast(attackType, sourceIp) {
    const toast = document.getElementById('danger-alert-toast');
    const msg = document.getElementById('toast-msg');
    
    msg.innerHTML = `<strong>${attackType}</strong> pattern detected originating from IP <span class="mono">${sourceIp}</span>.`;
    toast.classList.add('show');
    
    // Auto hide after 5 seconds
    setTimeout(() => {
        toast.classList.remove('show');
    }, 5000);
}

// 6. Analytics Charts Visualizations (Chart.js)
async function updateAnalytics() {
    try {
        const response = await fetch('/api/analytics');
        const data = await response.json();
        
        renderAttackDistributionChart(data.attack_distribution);
        renderProtocolBreakdownChart(data.protocol_distribution);
        
        // Update recent log analytics
        const tbody = document.getElementById('analytics-alerts-body');
        if (data.recent_alerts.length === 0) {
            tbody.innerHTML = `<tr><td colspan="4" class="placeholder-row">No security threats captured yet.</td></tr>`;
            return;
        }
        
        tbody.innerHTML = '';
        data.recent_alerts.slice(0, 5).forEach(alert => {
            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td class="mono">${alert.timestamp}</td>
                <td><span class="badge ${alert.attack_type === 'DDoS' ? 'ddos' : alert.attack_type === 'Port Scan' ? 'portscan' : 'bruteforce'}">${alert.attack_type}</span></td>
                <td><span class="badge ${alert.protocol.toLowerCase()}">${alert.protocol.toUpperCase()}</span></td>
                <td><span class="severity-badge ${alert.severity}">${alert.severity}</span></td>
            `;
            tbody.appendChild(tr);
        });
        
    } catch (e) {
        console.error('Error fetching analytics:', e);
    }
}

function renderAttackDistributionChart(dist) {
    const ctx = document.getElementById('attackTypeChart').getContext('2d');
    
    const labels = Object.keys(dist);
    const values = Object.values(dist);
    
    if (labels.length === 0) return;
    
    const colors = {
        'DDoS': '#f43f5e',
        'Port Scan': '#eab308',
        'Brute Force': '#9333ea',
        'Normal': '#10b981'
    };
    const backgroundColors = labels.map(l => colors[l] || '#3b82f6');
    
    if (attackChartInstance) {
        attackChartInstance.data.labels = labels;
        attackChartInstance.data.datasets[0].data = values;
        attackChartInstance.data.datasets[0].backgroundColor = backgroundColors;
        attackChartInstance.update();
    } else {
        attackChartInstance = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: labels,
                datasets: [{
                    data: values,
                    backgroundColor: backgroundColors,
                    borderWidth: 0,
                    hoverOffset: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'right',
                        labels: {
                            color: '#94a3b8',
                            font: { family: 'Outfit', size: 12 }
                        }
                    }
                },
                cutout: '65%'
            }
        });
    }
}

function renderProtocolBreakdownChart(dist) {
    const ctx = document.getElementById('protocolChart').getContext('2d');
    
    const labels = Object.keys(dist).map(l => l.toUpperCase());
    const values = Object.values(dist);
    
    if (labels.length === 0) return;
    
    const colors = {
        'TCP': '#3b82f6',
        'UDP': '#eab308',
        'ICMP': '#10b981'
    };
    const backgroundColors = labels.map(l => colors[l] || '#8b5cf6');
    
    if (protocolChartInstance) {
        protocolChartInstance.data.labels = labels;
        protocolChartInstance.data.datasets[0].data = values;
        protocolChartInstance.data.datasets[0].backgroundColor = backgroundColors;
        protocolChartInstance.update();
    } else {
        protocolChartInstance = new Chart(ctx, {
            type: 'bar',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Threat Counts',
                    data: values,
                    backgroundColor: backgroundColors,
                    borderRadius: 6,
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    x: {
                        grid: { display: false },
                        ticks: { color: '#94a3b8', font: { family: 'Outfit' } }
                    },
                    y: {
                        grid: { color: 'rgba(255, 255, 255, 0.05)' },
                        ticks: { color: '#94a3b8', font: { family: 'Outfit' }, stepSize: 1 }
                    }
                }
            }
        });
    }
}

// 7. Machine Learning Model Selection & Confusion Matrix
async function fetchModelMetrics() {
    try {
        const response = await fetch('/api/model/metrics');
        const data = await response.json();
        
        modelMetrics = data;
        
        // Write metrics to DOM cards
        for (const [modelName, metrics] of Object.entries(data)) {
            const prefix = {
                'random_forest': 'rf',
                'decision_tree': 'dt',
                'svm': 'svm'
            }[modelName];
            
            if (prefix) {
                document.getElementById(`${prefix}-val-accuracy`).textContent = (metrics.accuracy * 100).toFixed(2) + '%';
                document.getElementById(`${prefix}-val-f1`).textContent = (metrics.f1_score * 100).toFixed(2) + '%';
                document.getElementById(`${prefix}-val-precision`).textContent = (metrics.precision * 100).toFixed(2) + '%';
                document.getElementById(`${prefix}-val-recall`).textContent = (metrics.recall * 100).toFixed(2) + '%';
            }
        }
        
        // Draw confusion matrix for currently active model
        drawConfusionMatrix(activeModel);
    } catch (e) {
        console.error('Error fetching metrics:', e);
    }
}

function updateActiveModelCard(modelName) {
    const cards = ['random_forest', 'decision_tree', 'svm'];
    cards.forEach(c => {
        const card = document.getElementById(`model-card-${c}`);
        const badge = document.getElementById(`badge-${{
            'random_forest': 'rf',
            'decision_tree': 'dt',
            'svm': 'svm'
        }[c]}`);
        
        if (c === modelName) {
            card.classList.add('active');
            badge.textContent = 'Active Engine';
        } else {
            card.classList.remove('active');
            badge.textContent = 'Inactive';
        }
    });
}

function setupModelSelector() {
    const buttons = document.querySelectorAll('.select-model-btn');
    buttons.forEach(btn => {
        btn.addEventListener('click', async () => {
            const targetModel = btn.getAttribute('data-model');
            if (targetModel === activeModel) return;
            
            try {
                const response = await fetch('/api/model/switch', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ model_name: targetModel })
                });
                const result = await response.json();
                
                if (result.success) {
                    activeModel = targetModel;
                    updateActiveModelCard(targetModel);
                    document.getElementById('cm-active-model-name').textContent = {
                        'random_forest': 'Random Forest',
                        'decision_tree': 'Decision Tree',
                        'svm': 'Support Vector Machine'
                    }[targetModel];
                    
                    drawConfusionMatrix(targetModel);
                    addSimLogEntry('system', `Switched active classifier to ${targetModel.toUpperCase()} logic.`);
                    updateAppStatus();
                }
            } catch (err) {
                console.error(err);
            }
        });
    });
}

function drawConfusionMatrix(modelName) {
    if (!modelMetrics || !modelMetrics[modelName]) return;
    
    const matrix = modelMetrics[modelName].confusion_matrix;
    
    // Grid coordinate update
    // Classes sorted order in python metrics: 'Brute Force', 'DDoS', 'Normal', 'Port Scan'
    // Let's verify class ordering from the metrics json
    const classes = modelMetrics[modelName].classes;
    
    // We want the matrix layout in table:
    // Headers: Normal, DDoS, Port Scan, Brute Force
    // Rows: Normal, DDoS, Port Scan, Brute Force
    
    const tableClasses = ['Normal', 'DDoS', 'Port Scan', 'Brute Force'];
    
    for (let r = 0; r < tableClasses.length; r++) {
        for (let c = 0; c < tableClasses.length; c++) {
            const cellId = `cm-${r}-${c}`;
            const cellEl = document.getElementById(cellId);
            
            // Find index of actual row class and predicted col class in model metrics
            const metricsRowIdx = classes.indexOf(tableClasses[r]);
            const metricsColIdx = classes.indexOf(tableClasses[c]);
            
            if (metricsRowIdx !== -1 && metricsColIdx !== -1) {
                const val = matrix[metricsRowIdx][metricsColIdx];
                cellEl.textContent = val;
                
                // Color cell based on density (relative to diagonal)
                cellEl.className = 'cm-cell';
                if (r === c) {
                    // Diagonal (Correct Predictions)
                    if (val > 100) cellEl.classList.add('score-high');
                    else if (val > 0) cellEl.classList.add('score-med');
                    else cellEl.classList.add('score-low');
                } else {
                    // Off-diagonal (Errors)
                    if (val > 20) cellEl.classList.add('score-low'); // red glow for high error count
                    else if (val > 0) cellEl.style.color = '#fda4af'; // light pink for minor errors
                }
            }
        }
    }
}
