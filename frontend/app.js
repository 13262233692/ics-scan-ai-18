const API_BASE = '/api';

const elements = {
    codeEditor: document.getElementById('codeEditor'),
    lineNumbers: document.getElementById('lineNumbers'),
    highlightLayer: document.getElementById('highlightLayer'),
    filename: document.getElementById('filename'),
    analyzeBtn: document.getElementById('analyzeBtn'),
    sampleBtn: document.getElementById('sampleBtn'),
    clearBtn: document.getElementById('clearBtn'),
    enableRules: document.getElementById('enableRules'),
    enableML: document.getElementById('enableML'),
    issuesList: document.getElementById('issuesList'),
    statsSummary: document.getElementById('statsSummary'),
    loadingOverlay: document.getElementById('loadingOverlay'),
    vulnGrid: document.getElementById('vulnGrid'),
    filterBtns: document.querySelectorAll('.filter-btn')
};

let currentAnalysisResult = null;
let currentFilter = 'all';

const vulnerabilityIcons = {
    array_out_of_bounds: '\u{1F4E6}',
    infinite_loop: '\u{1F504}',
    uninitialized_variable: '\u{2753}',
    division_by_zero: '\u{2797}',
    null_pointer_dereference: '\u{1F480}',
    resource_leak: '\u{1F50C}'
};

function init() {
    updateLineNumbers();
    loadVulnerabilityTypes();
    setupEventListeners();
}

function setupEventListeners() {
    elements.codeEditor.addEventListener('input', updateLineNumbers);
    elements.codeEditor.addEventListener('scroll', syncScroll);

    elements.analyzeBtn.addEventListener('click', analyzeCode);
    elements.sampleBtn.addEventListener('click', loadSampleCode);
    elements.clearBtn.addEventListener('click', clearEditor);

    elements.filterBtns.forEach(btn => {
        btn.addEventListener('click', () => setFilter(btn.dataset.severity));
    });
}

function updateLineNumbers() {
    const lines = elements.codeEditor.value.split('\n');
    const lineCount = lines.length;

    let lineNumbersHtml = '';
    for (let i = 1; i <= lineCount; i++) {
        lineNumbersHtml += `${i}\n`;
    }
    elements.lineNumbers.textContent = lineNumbersHtml;
}

function syncScroll() {
    elements.lineNumbers.scrollTop = elements.codeEditor.scrollTop;
}

function setFilter(severity) {
    currentFilter = severity;

    elements.filterBtns.forEach(btn => {
        btn.classList.toggle('active', btn.dataset.severity === severity);
    });

    renderIssues();
}

async function loadSampleCode() {
    try {
        const response = await fetch(`${API_BASE}/sample`);
        const data = await response.json();
        elements.codeEditor.value = data.code;
        elements.filename.value = data.filename;
        updateLineNumbers();
        clearHighlights();
        clearResults();
    } catch (error) {
        console.error('Failed to load sample:', error);
    }
}

function clearEditor() {
    elements.codeEditor.value = '';
    elements.filename.value = 'program.st';
    updateLineNumbers();
    clearHighlights();
    clearResults();
}

function clearResults() {
    elements.issuesList.innerHTML = `
        <div class="empty-state">
            <div class="empty-icon">\u{1F4CB}</div>
            <p>\u70B9\u51FB\u201C\u5F00\u59CB\u5206\u6790\u201D\u6309\u94AE\u8FDB\u884C\u4EE3\u7801\u68C0\u6D4B</p>
        </div>
    `;
    elements.statsSummary.innerHTML = '<span class="stat-item">\u7B49\u5F85\u5206\u6790...</span>';
    currentAnalysisResult = null;
}

function clearHighlights() {
    elements.highlightLayer.innerHTML = '';
}

async function loadVulnerabilityTypes() {
    try {
        const response = await fetch(`${API_BASE}/vulnerabilities`);
        const data = await response.json();

        elements.vulnGrid.innerHTML = data.vulnerabilities.map(vuln => `
            <div class="vuln-card">
                <div class="vuln-name">
                    <span>${vulnerabilityIcons[vuln.type] || '\u26A0\uFE0F'}</span>
                    <span>${vuln.name}</span>
                </div>
                <div class="vuln-description">${vuln.description}</div>
            </div>
        `).join('');
    } catch (error) {
        console.error('Failed to load vulnerabilities:', error);
    }
}

async function analyzeCode() {
    const code = elements.codeEditor.value.trim();

    if (!code) {
        alert('\u8BF7\u8F93\u5165\u4EE3\u7801');
        return;
    }

    showLoading(true);
    clearHighlights();

    try {
        const response = await fetch(`${API_BASE}/analyze`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                code: code,
                filename: elements.filename.value,
                enable_rules: elements.enableRules.checked,
                enable_ml: elements.enableML.checked
            })
        });

        const result = await response.json();
        currentAnalysisResult = result;

        if (result.success) {
            renderIssues();
            renderStats();
            highlightIssues(result.issues);
        } else {
            showError(result.summary?.error || '\u5206\u6790\u5931\u8D25');
        }
    } catch (error) {
        console.error('Analysis error:', error);
        showError('\u7F51\u7EDC\u9519\u8BEF\uFF0C\u8BF7\u68C0\u67E5\u670D\u52A1\u662F\u5426\u8FD0\u884C');
    } finally {
        showLoading(false);
    }
}

function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function renderIssues() {
    if (!currentAnalysisResult || !currentAnalysisResult.issues.length) {
        elements.issuesList.innerHTML = `
            <div class="empty-state">
                <div class="empty-icon">\u2705</div>
                <p>\u672A\u53D1\u73B0\u95EE\u9898</p>
            </div>
        `;
        return;
    }

    let issues = currentAnalysisResult.issues;

    if (currentFilter !== 'all') {
        issues = issues.filter(issue => issue.severity === currentFilter);
    }

    issues.sort((a, b) => {
        const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
        return severityOrder[a.severity] - severityOrder[b.severity];
    });

    elements.issuesList.innerHTML = issues.map(issue => {
        const desc = issue.description;
        const astNode = issue.ast_node;
        const fixSug = issue.fix_suggestion;

        let detailHtml = '';

        if (desc) {
            detailHtml += `
                <div class="issue-detail-section">
                    <div class="detail-header" onclick="toggleDetail(this)">
                        <span>\u{1F4D6} \u6F0F\u6D1E\u8BE6\u7EC6\u63CF\u8FF0</span>
                        <span class="toggle-arrow">\u25BC</span>
                    </div>
                    <div class="detail-content">
                        <div class="detail-item">
                            <span class="detail-label">\u6982\u8981:</span>
                            <span>${escapeHtml(desc.summary)}</span>
                        </div>
                        <div class="detail-item">
                            <span class="detail-label">\u6280\u672F\u7EC6\u8282:</span>
                            <span class="technical-detail">${escapeHtml(desc.technical_detail)}</span>
                        </div>
                        <div class="detail-item">
                            <span class="detail-label">\u5F71\u54CD:</span>
                            <span class="impact-text">${escapeHtml(desc.impact)}</span>
                        </div>
                        <div class="detail-references">
                            ${desc.iec_reference ? `<span class="ref-badge">\u{1F4D1} ${escapeHtml(desc.iec_reference)}</span>` : ''}
                            ${desc.cwe_id ? `<span class="ref-badge cwe">${escapeHtml(desc.cwe_id)}</span>` : ''}
                        </div>
                    </div>
                </div>
            `;
        }

        if (astNode) {
            detailHtml += `
                <div class="issue-detail-section">
                    <div class="detail-header" onclick="toggleDetail(this)">
                        <span>\u{1F3AF} AST \u8282\u70B9\u5B9A\u4F4D</span>
                        <span class="toggle-arrow">\u25BC</span>
                    </div>
                    <div class="detail-content">
                        <div class="ast-info">
                            <div class="ast-field">
                                <span class="ast-label">\u8282\u70B9\u7C7B\u578B:</span>
                                <span class="ast-value node-type-badge">${escapeHtml(astNode.node_type)}</span>
                            </div>
                            <div class="ast-field">
                                <span class="ast-label">\u8282\u70B9ID:</span>
                                <span class="ast-value">${escapeHtml(astNode.node_id)}</span>
                            </div>
                            <div class="ast-field">
                                <span class="ast-label">\u884C\u8303\u56F4:</span>
                                <span class="ast-value">${astNode.start_line}${astNode.end_line && astNode.end_line !== astNode.start_line ? ' - ' + astNode.end_line : ''}</span>
                            </div>
                            ${astNode.parent_type ? `
                                <div class="ast-field">
                                    <span class="ast-label">\u7236\u8282\u70B9:</span>
                                    <span class="ast-value">${escapeHtml(astNode.parent_type)}</span>
                                </div>
                            ` : ''}
                            ${astNode.children_types && astNode.children_types.length > 0 ? `
                                <div class="ast-field">
                                    <span class="ast-label">\u5B50\u8282\u70B9:</span>
                                    <span class="ast-value">${astNode.children_types.map(t => `<span class="child-type-badge">${escapeHtml(t)}</span>`).join(' ')}</span>
                                </div>
                            ` : ''}
                            ${astNode.code_snippet ? `
                                <div class="ast-field">
                                    <span class="ast-label">\u4EE3\u7801\u7247\u6BB5:</span>
                                    <pre class="ast-code-snippet">${escapeHtml(astNode.code_snippet)}</pre>
                                </div>
                            ` : ''}
                        </div>
                    </div>
                </div>
            `;
        }

        if (fixSug) {
            detailHtml += `
                <div class="issue-detail-section">
                    <div class="detail-header" onclick="toggleDetail(this)">
                        <span>\u{1F527} \u4FEE\u590D\u5EFA\u8BAE</span>
                        <span class="toggle-arrow">\u25BC</span>
                    </div>
                    <div class="detail-content">
                        <div class="fix-description">${escapeHtml(fixSug.description)}</div>
                        <div class="fix-automation-level">
                            <span class="automation-badge ${fixSug.automation_level}">${getAutomationText(fixSug.automation_level)}</span>
                        </div>
                        ${fixSug.code_before ? `
                            <div class="code-comparison">
                                <div class="code-diff-label">\u{274C} \u4FEE\u590D\u524D:</div>
                                <pre class="code-before">${escapeHtml(fixSug.code_before)}</pre>
                                <div class="code-diff-label">\u2705 \u4FEE\u590D\u540E:</div>
                                <pre class="code-after">${escapeHtml(fixSug.code_after)}</pre>
                            </div>
                        ` : ''}
                    </div>
                </div>
            `;
        }

        return `
            <div class="issue-card ${issue.severity}" onclick="goToLine(${issue.line})">
                <div class="issue-header">
                    <div class="issue-title">
                        ${getIssueTitle(issue.type)}
                    </div>
                    <div class="issue-badges">
                        <span class="badge badge-severity ${issue.severity}">${getSeverityText(issue.severity)}</span>
                        <span class="badge badge-source ${issue.source === 'ml' ? 'ml' : ''}">${issue.source === 'ml' ? 'AI' : '\u89C4\u5219'}</span>
                        <span class="badge badge-confidence">${Math.round(issue.confidence * 100)}%</span>
                    </div>
                </div>
                <div class="issue-line">\u{1F4CD} \u7B2C ${issue.line} \u884C${issue.end_line && issue.end_line !== issue.line ? ' - ' + issue.end_line + ' \u884C' : ''}</div>
                <div class="issue-message">${escapeHtml(issue.message)}</div>
                ${issue.suggestion ? `<div class="issue-suggestion">\u{1F4A1} ${escapeHtml(issue.suggestion)}</div>` : ''}
                <div class="issue-confidence-bar">
                    <div class="confidence-fill" style="width: ${Math.round(issue.confidence * 100)}%"></div>
                </div>
                ${detailHtml}
            </div>
        `;
    }).join('');
}

function renderStats() {
    if (!currentAnalysisResult) return;

    const summary = currentAnalysisResult.summary;
    const stats = [];

    if (summary.by_severity.critical > 0) {
        stats.push(`<span class="stat-item critical">\u4E25\u91CD: ${summary.by_severity.critical}</span>`);
    }
    if (summary.by_severity.high > 0) {
        stats.push(`<span class="stat-item high">\u9AD8: ${summary.by_severity.high}</span>`);
    }
    if (summary.by_severity.medium > 0) {
        stats.push(`<span class="stat-item medium">\u4E2D: ${summary.by_severity.medium}</span>`);
    }
    if (summary.by_severity.low > 0) {
        stats.push(`<span class="stat-item low">\u4F4E: ${summary.by_severity.low}</span>`);
    }

    if (stats.length === 0) {
        stats.push('<span class="stat-item">\u65E0\u95EE\u9898</span>');
    }

    stats.push(`<span class="stat-item">\u8017\u65F6: ${Math.round(currentAnalysisResult.execution_time_ms)}ms</span>`);

    elements.statsSummary.innerHTML = stats.join('');
}

function highlightIssues(issues) {
    const lineHeight = 22.4;
    const uniqueLines = new Map();

    issues.forEach(issue => {
        const line = issue.line;
        if (!uniqueLines.has(line) || getSeverityPriority(issue.severity) < getSeverityPriority(uniqueLines[line])) {
            uniqueLines.set(line, issue.severity);
        }
    });

    let highlightsHtml = '';
    uniqueLines.forEach((severity, line) => {
        const top = (line - 1) * lineHeight;
        highlightsHtml += `<div class="line-highlight ${severity}" style="top: ${top}px; height: ${lineHeight}px;"></div>`;
    });

    elements.highlightLayer.innerHTML = highlightsHtml;
}

function goToLine(lineNumber) {
    const lines = elements.codeEditor.value.split('\n');
    let charCount = 0;

    for (let i = 0; i < lineNumber - 1; i++) {
        charCount += lines[i].length + 1;
    }

    elements.codeEditor.focus();
    elements.codeEditor.setSelectionRange(charCount, charCount);

    const lineHeight = 22.4;
    elements.codeEditor.scrollTop = (lineNumber - 5) * lineHeight;
}

function toggleDetail(header) {
    const content = header.nextElementSibling;
    const arrow = header.querySelector('.toggle-arrow');
    if (content.style.display === 'none' || !content.style.display) {
        content.style.display = 'block';
        arrow.textContent = '\u25B2';
    } else {
        content.style.display = 'none';
        arrow.textContent = '\u25BC';
    }
}

function getIssueTitle(type) {
    const titles = {
        array_out_of_bounds: '\u{1F4E6} \u6570\u7EC4\u8D8A\u754C',
        infinite_loop: '\u{1F504} \u65E0\u9650\u5FAA\u73AF',
        uninitialized_variable: '\u2753 \u672A\u521D\u59CB\u5316\u53D8\u91CF',
        division_by_zero: '\u2797 \u9664\u96F6\u9519\u8BEF',
        null_pointer_dereference: '\u{1F480} \u7A7A\u6307\u9488\u89E3\u5F15\u7528',
        resource_leak: '\u{1F50C} \u8D44\u6E90\u6CC4\u6F0F'
    };
    return titles[type] || `\u26A0\uFE0F ${type}`;
}

function getSeverityText(severity) {
    const texts = {
        critical: '\u4E25\u91CD',
        high: '\u9AD8',
        medium: '\u4E2D',
        low: '\u4F4E'
    };
    return texts[severity] || severity;
}

function getAutomationText(level) {
    const texts = {
        auto: '\u81EA\u52A8\u4FEE\u590D',
        semi_auto: '\u534A\u81EA\u52A8',
        manual: '\u624B\u52A8\u4FEE\u590D'
    };
    return texts[level] || level;
}

function getSeverityPriority(severity) {
    const priorities = { critical: 0, high: 1, medium: 2, low: 3 };
    return priorities[severity] || 99;
}

function showLoading(show) {
    elements.loadingOverlay.style.display = show ? 'flex' : 'none';
    elements.analyzeBtn.disabled = show;
}

function showError(message) {
    elements.issuesList.innerHTML = `
        <div class="empty-state">
            <div class="empty-icon">\u274C</div>
            <p>${message}</p>
        </div>
    `;
}

window.goToLine = goToLine;
window.toggleDetail = toggleDetail;

document.addEventListener('DOMContentLoaded', init);
