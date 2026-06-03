// 历史页面JavaScript - 重构版（支持批次分组和筛选）

let currentFilters = {
    days: null,
    limit: 100,      // 总获取数量
    pageSize: 20,    // 每页显示数量
    type: '',
    threat_min: '',
    confidence_min: '',
    page: 1
};

let totalBatches = 0;  // 总批次数（用于分页计算）

// 批次详情筛选器状态
let batchDetailFilters = {
    type: '',
    threat_min: '',
    threat_max: '',
    confidence_min: '',
    confidence_max: '',
    attack_type: ''
};

// 活动任务轮询定时器和状态
let activeTasksPoller = null;
let hasActiveTasks = false;  // 是否有活动任务
let pollingInterval = 1000;  // 当前轮询间隔（毫秒）
const FAST_POLLING = 1000;   // 有任务时：每1秒
const SLOW_POLLING = 60000;  // 无任务时：每60秒

document.addEventListener('DOMContentLoaded', function() {
    // 初始加载
    loadBatchHistory();
    
    // 启动活动任务轮询（智能频率）
    loadActiveTasks();
    startActiveTasksPolling();
    
    // 日期过滤器
    const daysFilter = document.getElementById('daysFilter');
    if (daysFilter) {
        daysFilter.addEventListener('change', function() {
            currentFilters.days = this.value ? parseInt(this.value) : null;
            currentFilters.page = 1;  // 重置页码
            loadBatchHistory();
        });
    }
    
    // 每页显示数量选择器
    const pageSizeSelect = document.getElementById('pageSizeSelect');
    if (pageSizeSelect) {
        pageSizeSelect.addEventListener('change', function() {
            currentFilters.pageSize = parseInt(this.value);
            currentFilters.page = 1;  // 重置页码
            loadBatchHistory();
        });
    }
    
    // 筛选器事件监听
    setupFilters();
});

// 设置筛选器
function setupFilters() {
    const typeFilter = document.getElementById('typeFilter');
    const threatFilter = document.getElementById('threatFilter');
    const confidenceFilter = document.getElementById('confidenceFilter');
    
    if (typeFilter) {
        typeFilter.addEventListener('change', function() {
            currentFilters.type = this.value;
            currentFilters.page = 1;  // 重置页码
            loadBatchHistory();
        });
    }
    
    if (threatFilter) {
        threatFilter.addEventListener('change', function() {
            currentFilters.threat_min = this.value ? parseFloat(this.value) : '';
            currentFilters.page = 1;  // 重置页码
            loadBatchHistory();
        });
    }
    
    if (confidenceFilter) {
        confidenceFilter.addEventListener('change', function() {
            currentFilters.confidence_min = this.value ? parseFloat(this.value) : '';
            currentFilters.page = 1;  // 重置页码
            loadBatchHistory();
        });
    }
}

/**
 * 刷新历史记录（手动触发）
 */
async function refreshHistory() {
    // 同时刷新活动任务和历史记录
    await loadActiveTasks();
    await loadBatchHistory();
}

// 加载批次历史（新版API）
async function loadBatchHistory() {
    const historyList = document.getElementById('historyList');
    const historyStats = document.getElementById('historyStats');
    
    // 显示加载状态
    utils.showLoading(historyList);
    
    try {
        // 构建查询参数
        const params = new URLSearchParams();
        if (currentFilters.days) params.append('days', currentFilters.days);
        if (currentFilters.limit) params.append('limit', currentFilters.limit);
        if (currentFilters.type) params.append('type', currentFilters.type);
        if (currentFilters.threat_min) params.append('threat_min', currentFilters.threat_min);
        if (currentFilters.confidence_min) params.append('confidence_min', currentFilters.confidence_min);
        
        const url = '/api/history/batches?' + params.toString();
        const response = await fetch(url);
        const data = await response.json();
        
        if (data.success) {
            // 更新统计信息
            updateBatchStats(data.analysis);
            
            // 显示批次记录（折叠展示）
            displayBatchRecords(data.batches);
        } else {
            throw new Error(data.error || '加载失败');
        }
    } catch (error) {
        historyList.innerHTML = `
            <div class="error-message">
                <i class="fas fa-exclamation-triangle"></i>
                <p>加载失败: ${error.message}</p>
            </div>
        `;
        utils.showNotification('加载历史失败: ' + error.message, 'error');
    }
}

// 更新统计信息
function updateBatchStats(analysis) {
    if (!analysis) return;
    
    document.getElementById('totalDetections').textContent = analysis.total_samples || 0;
    document.getElementById('attackCount').textContent = analysis.total_attacks || 0;
    document.getElementById('attackRate').textContent = (analysis.attack_rate || 0) + '%';
    
    // 更新批次统计
    const batchInfo = `${analysis.total_batches || 0} 批次 + ${analysis.total_singles || 0} 单次`;
    document.getElementById('avgThreatScore').textContent = batchInfo;
}

// 显示批次记录（折叠展示，支持分页）
function displayBatchRecords(batches) {
    const historyList = document.getElementById('historyList');
    
    if (!batches || batches.length === 0) {
        historyList.innerHTML = `
            <div class="empty-state">
                <i class="fas fa-inbox"></i>
                <p>暂无检测历史记录</p>
            </div>
        `;
        return;
    }
    
    // 分页处理 - 使用动态pageSize
    const pageSize = currentFilters.pageSize;
    const startIdx = (currentFilters.page - 1) * pageSize;
    const endIdx = startIdx + pageSize;
    const pageBatches = batches.slice(startIdx, endIdx);
    const totalPages = Math.ceil(batches.length / pageSize);
    
    let html = `
        <div class="records-info">
            <i class="fas fa-info-circle"></i>
            <span>当前显示 ${startIdx + 1}-${Math.min(endIdx, batches.length)} 条，共 ${batches.length} 条记录</span>
        </div>
        <div class="batch-records">
    `;
    
    pageBatches.forEach((item, index) => {
        const actualIndex = startIdx + index + 1;
        if (item.type === 'batch') {
            // 批次记录（折叠卡片）
            html += renderBatchCard(item, actualIndex);
        } else {
            // 单次检测记录
            html += renderSingleRecord(item, actualIndex);
        }
    });
    
    html += '</div>';
    
    // 添加分页控件
    if (totalPages > 1) {
        html += renderHistoryPagination(totalPages, currentFilters.page);
    }
    
    historyList.innerHTML = html;
}

// 渲染主列表分页控件
function renderHistoryPagination(totalPages, currentPage) {
    let html = '<div class="history-pagination"><div class="pagination-info">';
    html += `第 ${currentPage} / ${totalPages} 页</div><div class="pagination-buttons">`;
    
    // 上一页
    if (currentPage > 1) {
        html += `<button class="page-btn" onclick="changeHistoryPage(${currentPage - 1})">
            <i class="fas fa-chevron-left"></i> 上一页
        </button>`;
    }
    
    // 页码
    const startPage = Math.max(1, currentPage - 2);
    const endPage = Math.min(totalPages, currentPage + 2);
    
    if (startPage > 1) {
        html += `<button class="page-btn" onclick="changeHistoryPage(1)">1</button>`;
        if (startPage > 2) html += '<span class="page-ellipsis">...</span>';
    }
    
    for (let i = startPage; i <= endPage; i++) {
        html += `<button class="page-btn ${i === currentPage ? 'active' : ''}" 
                         onclick="changeHistoryPage(${i})">${i}</button>`;
    }
    
    if (endPage < totalPages) {
        if (endPage < totalPages - 1) html += '<span class="page-ellipsis">...</span>';
        html += `<button class="page-btn" onclick="changeHistoryPage(${totalPages})">${totalPages}</button>`;
    }
    
    // 下一页
    if (currentPage < totalPages) {
        html += `<button class="page-btn" onclick="changeHistoryPage(${currentPage + 1})">
            下一页 <i class="fas fa-chevron-right"></i>
        </button>`;
    }
    
    html += '</div></div>';
    return html;
}

// 切换主列表页码
function changeHistoryPage(newPage) {
    currentFilters.page = newPage;
    // 滚动到顶部
    window.scrollTo({ top: 0, behavior: 'smooth' });
    // 重新加载当前页
    loadBatchHistory();
}

// 渲染批次卡片
function renderBatchCard(batch, recordNumber) {
    const threatClass = getThreatClass(batch.avg_threat_score);
    const statusBadge = getBatchStatusBadge(batch.batch_status);
    const attackRate = batch.attack_rate || 0;
    const rateColor = attackRate > 50 ? '#ff4444' : attackRate > 20 ? '#ff9800' : '#4caf50';
    
    return `
        <div class="batch-card" data-batch-id="${batch.batch_id}">
            <div class="batch-header" onclick="toggleBatchExpand('${batch.batch_id}')">
                <div class="batch-info">
                    <div class="batch-number">
                        <i class="fas fa-layer-group"></i> #${recordNumber}
                    </div>
                    <div class="batch-title">
                        批量检测 - ${batch.sample_count} 个样本
                        ${statusBadge}
                    </div>
                    <div class="batch-time">${utils.formatDateTime(batch.timestamp)}</div>
                </div>
                <div class="batch-stats-inline">
                    <div class="stat-inline">
                        <span class="stat-label">攻击率:</span>
                        <span class="stat-value" style="color: ${rateColor}; font-weight: 700;">
                            ${attackRate.toFixed(1)}%
                        </span>
                    </div>
                    <div class="stat-inline">
                        <span class="stat-label">最高威胁:</span>
                        <span class="stat-value ${threatClass}">${batch.max_threat_score}/100</span>
                    </div>
                    <div class="stat-inline">
                        <span class="stat-label">平均置信度:</span>
                        <span class="stat-value">${(batch.avg_confidence * 100).toFixed(1)}%</span>
                    </div>
                </div>
                <button class="btn-expand">
                    <i class="fas fa-chevron-down"></i>
                </button>
            </div>
            
            <div class="batch-body collapsed" id="batch-body-${batch.batch_id}">
                <div class="batch-summary">
                    <div class="summary-item">
                        <i class="fas fa-shield-alt"></i>
                        <span>${batch.normal_count} 正常</span>
                    </div>
                    <div class="summary-item attack">
                        <i class="fas fa-exclamation-triangle"></i>
                        <span>${batch.attack_count} 攻击</span>
                    </div>
                    <div class="summary-item">
                        <i class="fas fa-chart-line"></i>
                        <span>平均威胁: ${batch.avg_threat_score}/100</span>
                    </div>
                </div>
                <div class="batch-actions">
                    <button class="btn-view-batch" onclick="showBatchDetail('${batch.batch_id}')">
                        <i class="fas fa-search"></i> 查看详细记录
                    </button>
                    <button class="btn-export-batch" onclick="exportBatchReportFromHistory('${batch.batch_id}')">
                        <i class="fas fa-file-download"></i> 导出报告
                    </button>
                </div>
            </div>
        </div>
    `;
}

// 渲染单次检测记录
function renderSingleRecord(record, recordNumber) {
        const threatLevel = record.threat_analysis.threat_level;
        const threatClass = utils.getThreatLevelClass(threatLevel);
    const isAttack = record.prediction.label === 1;
    
    return `
        <div class="single-record">
                <div class="record-header">
                <div class="record-number">
                    <i class="fas fa-file-alt"></i> #${recordNumber}
                </div>
                    <div class="record-time">${utils.formatDateTime(record.timestamp)}</div>
                    <span class="threat-badge ${threatClass}">${threatLevel}</span>
                </div>
                
                <div class="record-body">
                <div class="record-info-grid">
                    <div class="record-item">
                        <span class="record-label">类型:</span>
                        <span class="record-value ${isAttack ? 'attack' : 'normal'}" 
                              style="${isAttack ? 'color: #ff4444 !important; font-weight: 700 !important;' : 'color: #4caf50 !important;'}">
                            ${record.prediction.type}
                        </span>
                    </div>
                    
                    ${record.prediction.attack_type ? `
                        <div class="record-item">
                            <span class="record-label">攻击类型:</span>
                            <span class="record-value attack">${record.prediction.attack_type}</span>
                        </div>
                    ` : ''}
                    
                    <div class="record-item">
                        <span class="record-label">威胁得分:</span>
                        <span class="record-value">${record.threat_analysis.threat_score}/100</span>
                    </div>
                    
                    <div class="record-item">
                        <span class="record-label">置信度:</span>
                        <span class="record-value">${(record.prediction.confidence * 100).toFixed(1)}%</span>
                    </div>
                </div>
                
                <div class="record-actions">
                    <button class="btn-record-action btn-view" onclick="showRecordDetail(${record.id})">
                        <i class="fas fa-eye"></i> 查看详情
                    </button>
                    <button class="btn-record-action btn-export" onclick="exportSingleReport(${record.id})">
                        <i class="fas fa-file-download"></i> 导出报告
                    </button>
                </div>
                </div>
            </div>
        `;
}

// 切换批次展开/折叠
function toggleBatchExpand(batchId) {
    const batchBody = document.getElementById(`batch-body-${batchId}`);
    const batchCard = document.querySelector(`[data-batch-id="${batchId}"]`);
    const expandBtn = batchCard.querySelector('.btn-expand i');
    
    if (batchBody.classList.contains('collapsed')) {
        batchBody.classList.remove('collapsed');
        batchBody.classList.add('expanded');
        expandBtn.style.transform = 'rotate(180deg)';
    } else {
        batchBody.classList.add('collapsed');
        batchBody.classList.remove('expanded');
        expandBtn.style.transform = 'rotate(0deg)';
    }
}

// 显示批次详细记录（悬浮窗）
async function showBatchDetail(batchId) {
    try {
        utils.showNotification('正在加载批次详情...', 'info');
        
        const response = await fetch(`/api/history/batch/${batchId}`);
        const data = await response.json();
        
        if (data.success) {
            // 缓存记录数据
            cachedBatchRecords[batchId] = data.records;
            displayBatchModal(batchId, data.records, 1);
        } else {
            utils.showNotification('加载批次详情失败: ' + (data.error || '未知错误'), 'error');
        }
    } catch (error) {
        console.error('加载批次详情失败:', error);
        utils.showNotification('加载批次详情失败: ' + error.message, 'error');
    }
}

// 显示批次详情模态框
function displayBatchModal(batchId, records, currentPage = 1) {
    // 统计分析 - 修正：使用与detection_analyzer一致的判定逻辑
    const totalCount = records.length;
    const attackCount = records.filter(r => {
        const label = r.prediction.label;
        const type = r.prediction.type;
        const attackProb = r.prediction.probability_attack || 0;
        // 判定为攻击：label == 1 或 type == '攻击' 或 攻击概率 > 0.5
        return label === 1 || label === '1' || type === '攻击' || attackProb > 0.5;
    }).length;
    const normalCount = totalCount - attackCount;
    const attackRate = totalCount > 0 ? ((attackCount / totalCount) * 100).toFixed(1) : '0.0';
    
    // 攻击类型分布 - 修正：只统计真正的攻击样本
    const attackTypes = {};
    records.forEach(r => {
        const label = r.prediction.label;
        const type = r.prediction.type;
        const attackProb = r.prediction.probability_attack || 0;
        const isAttack = label === 1 || label === '1' || type === '攻击' || attackProb > 0.5;
        
        if (isAttack && r.prediction.attack_type) {
            attackTypes[r.prediction.attack_type] = (attackTypes[r.prediction.attack_type] || 0) + 1;
        }
    });
    
    // 威胁等级分布
    const threatLevels = {};
    records.forEach(r => {
        const level = r.threat_analysis.threat_level;
        threatLevels[level] = (threatLevels[level] || 0) + 1;
    });
    
    // 构建HTML
    let html = `
        <div class="batch-modal" id="batchModal" onclick="closeBatchModalOnOutside(event)">
            <div class="batch-modal-content">
                <div class="batch-modal-header">
                    <h3><i class="fas fa-layer-group"></i> 批次详情 - ${batchId}</h3>
                    <button class="btn-close-modal" onclick="closeBatchModal()">
                        <i class="fas fa-times"></i>
                    </button>
                </div>
                
                <div class="batch-modal-body">
                    <!-- 批次摘要 -->
                    <div class="batch-summary-section">
                        <h4><i class="fas fa-chart-pie"></i> 批次摘要</h4>
                        <div class="batch-summary-grid">
                            <div class="summary-card">
                                <div class="summary-value">${totalCount}</div>
                                <div class="summary-label">总样本数</div>
                            </div>
                            <div class="summary-card normal">
                                <div class="summary-value">${normalCount}</div>
                                <div class="summary-label">正常流量</div>
                            </div>
                            <div class="summary-card attack">
                                <div class="summary-value">${attackCount}</div>
                                <div class="summary-label">攻击流量</div>
                            </div>
                            <div class="summary-card rate">
                                <div class="summary-value">${attackRate}%</div>
                                <div class="summary-label">攻击率</div>
                            </div>
                        </div>
                    </div>
                    
                    ${Object.keys(attackTypes).length > 0 ? `
                        <div class="attack-types-section">
                            <h4><i class="fas fa-virus"></i> 攻击类型分布</h4>
                            <div class="attack-types-grid">
                                ${Object.entries(attackTypes).map(([type, count]) => `
                                    <div class="attack-type-chip">
                                        <span class="type-name">${type}</span>
                                        <span class="type-count">${count}</span>
                                    </div>
                                `).join('')}
                            </div>
                        </div>
                    ` : ''}
                    
                    <!-- 详细记录列表（分页+筛选） -->
                    <div class="batch-records-section">
                        <div class="section-header">
                            <h4><i class="fas fa-list"></i> 详细记录 (共${totalCount}条)</h4>
                            <button class="btn-toggle-filters" onclick="toggleBatchDetailFilters()">
                                <i class="fas fa-filter"></i> 筛选
                            </button>
                        </div>
                        
                        <!-- 筛选器（默认隐藏） -->
                        <div class="batch-detail-filters" id="batchDetailFilters-${batchId}" style="display: none;">
                            <select class="filter-select-small" onchange="updateBatchDetailFilter('type', this.value, '${batchId}')">
                                <option value="">全部类型</option>
                                <option value="attack">仅攻击</option>
                                <option value="normal">仅正常</option>
                            </select>
                            <select class="filter-select-small" onchange="updateBatchDetailFilter('threat_min', this.value, '${batchId}')">
                                <option value="">威胁得分下限</option>
                                <option value="20">≥ 20</option>
                                <option value="40">≥ 40</option>
                                <option value="60">≥ 60</option>
                                <option value="80">≥ 80</option>
                            </select>
                            <select class="filter-select-small" onchange="updateBatchDetailFilter('threat_max', this.value, '${batchId}')">
                                <option value="">威胁得分上限</option>
                                <option value="40">≤ 40</option>
                                <option value="60">≤ 60</option>
                                <option value="80">≤ 80</option>
                                <option value="100">≤ 100</option>
                            </select>
                            <select class="filter-select-small" onchange="updateBatchDetailFilter('confidence_min', this.value, '${batchId}')">
                                <option value="">置信度下限</option>
                                <option value="0.5">≥ 50%</option>
                                <option value="0.7">≥ 70%</option>
                                <option value="0.8">≥ 80%</option>
                                <option value="0.9">≥ 90%</option>
                            </select>
                            <select class="filter-select-small" onchange="updateBatchDetailFilter('attack_type', this.value, '${batchId}')">
                                <option value="">全部攻击类型</option>
                                ${Object.keys(attackTypes).map(type => 
                                    `<option value="${type}">${type}</option>`
                                ).join('')}
                            </select>
                            <button class="btn-reset-filters" onclick="resetBatchDetailFilters('${batchId}')">
                                <i class="fas fa-undo"></i> 重置
                            </button>
                        </div>
                        
                        <div class="batch-records-list" id="batchRecordsList-${batchId}">
                            ${renderBatchRecordsPaginated(records, currentPage, batchId)}
                        </div>
                        <div class="batch-pagination" id="batchPagination-${batchId}">
                            ${renderPaginationControlsForBatch(records, currentPage, batchId)}
                        </div>
                    </div>
                </div>
                
                <div class="batch-modal-footer">
                    <button class="btn-primary" onclick="closeBatchModal()">
                        <i class="fas fa-times"></i> 关闭
                    </button>
                </div>
            </div>
            </div>
        `;
    
    // 移除已存在的模态框
    const existingModal = document.getElementById('batchModal');
    if (existingModal) {
        existingModal.remove();
    }
    
    // 添加到页面
    document.body.insertAdjacentHTML('beforeend', html);
    
    // 显示动画
    setTimeout(() => {
        const modal = document.getElementById('batchModal');
        if (modal) {
            modal.classList.add('show');
        }
    }, 10);
}

// 渲染批次中的单条记录
function renderBatchRecordItem(record, index) {
    const label = record.prediction.label;
    const type = record.prediction.type;
    const attackProb = record.prediction.probability_attack || 0;
    const isAttack = label === 1 || label === '1' || type === '攻击' || attackProb > 0.5;
    const threatClass = utils.getThreatLevelClass(record.threat_analysis.threat_level);
    
    return `
        <div class="batch-record-item">
            <div class="item-index">#${index + 1}</div>
            <div class="item-type ${isAttack ? 'attack' : 'normal'}">
                ${record.prediction.type}
            </div>
            ${record.prediction.attack_type ? `
                <div class="item-attack-type">${record.prediction.attack_type}</div>
            ` : '<div class="item-placeholder">-</div>'}
            <div class="item-threat">
                <span class="threat-badge ${threatClass}">${record.threat_analysis.threat_level}</span>
                <span class="threat-score">${record.threat_analysis.threat_score}</span>
            </div>
            <div class="item-confidence">${(record.prediction.confidence * 100).toFixed(1)}%</div>
            <button class="item-view-btn" onclick="showRecordDetailFromBatch(event, ${record.id})">
                <i class="fas fa-eye"></i>
            </button>
        </div>
    `;
}

// 从批次详情中查看单条记录（修正：阻止事件冒泡）
function showRecordDetailFromBatch(event, recordId) {
    event.stopPropagation();
    event.preventDefault();
    showRecordDetail(recordId);
}

// 渲染分页的批次记录（支持筛选）
function renderBatchRecordsPaginated(records, currentPage, batchId) {
    const pageSize = 20;
    
    // 应用筛选器
    let filteredRecords = records;
    
    // 类型筛选
    if (batchDetailFilters.type === 'attack') {
        filteredRecords = filteredRecords.filter(r => {
            const label = r.prediction.label;
            const type = r.prediction.type;
            const attackProb = r.prediction.probability_attack || 0;
            return label === 1 || label === '1' || type === '攻击' || attackProb > 0.5;
        });
    } else if (batchDetailFilters.type === 'normal') {
        filteredRecords = filteredRecords.filter(r => {
            const label = r.prediction.label;
            const type = r.prediction.type;
            const attackProb = r.prediction.probability_attack || 0;
            return !(label === 1 || label === '1' || type === '攻击' || attackProb > 0.5);
        });
    }
    
    // 威胁得分筛选
    if (batchDetailFilters.threat_min) {
        filteredRecords = filteredRecords.filter(r => 
            r.threat_analysis.threat_score >= parseFloat(batchDetailFilters.threat_min)
        );
    }
    if (batchDetailFilters.threat_max) {
        filteredRecords = filteredRecords.filter(r => 
            r.threat_analysis.threat_score <= parseFloat(batchDetailFilters.threat_max)
        );
    }
    
    // 置信度筛选
    if (batchDetailFilters.confidence_min) {
        filteredRecords = filteredRecords.filter(r => 
            r.prediction.confidence >= parseFloat(batchDetailFilters.confidence_min)
        );
    }
    if (batchDetailFilters.confidence_max) {
        filteredRecords = filteredRecords.filter(r => 
            r.prediction.confidence <= parseFloat(batchDetailFilters.confidence_max)
        );
    }
    
    // 攻击类型筛选
    if (batchDetailFilters.attack_type) {
        filteredRecords = filteredRecords.filter(r => 
            r.prediction.attack_type === batchDetailFilters.attack_type
        );
    }
    
    // 分页
    const startIdx = (currentPage - 1) * pageSize;
    const endIdx = startIdx + pageSize;
    const pageRecords = filteredRecords.slice(startIdx, endIdx);
    
    // 更新总数显示
    const countInfo = `<div class="filter-result-info">筛选结果: ${filteredRecords.length} / ${records.length} 条</div>`;
    
    return countInfo + pageRecords.map((record, idx) => renderBatchRecordItem(record, startIdx + idx)).join('');
}

// 渲染批次详情的分页控件（支持筛选）
function renderPaginationControlsForBatch(records, currentPage, batchId) {
    const pageSize = 20;
    
    // 计算筛选后的总数
    let filteredRecords = records;
    
    if (batchDetailFilters.type === 'attack') {
        filteredRecords = filteredRecords.filter(r => {
            const label = r.prediction.label;
            const type = r.prediction.type;
            const attackProb = r.prediction.probability_attack || 0;
            return label === 1 || label === '1' || type === '攻击' || attackProb > 0.5;
        });
    } else if (batchDetailFilters.type === 'normal') {
        filteredRecords = filteredRecords.filter(r => {
            const label = r.prediction.label;
            const type = r.prediction.type;
            const attackProb = r.prediction.probability_attack || 0;
            return !(label === 1 || label === '1' || type === '攻击' || attackProb > 0.5);
        });
    }
    
    if (batchDetailFilters.threat_min) {
        filteredRecords = filteredRecords.filter(r => 
            r.threat_analysis.threat_score >= parseFloat(batchDetailFilters.threat_min)
        );
    }
    if (batchDetailFilters.threat_max) {
        filteredRecords = filteredRecords.filter(r => 
            r.threat_analysis.threat_score <= parseFloat(batchDetailFilters.threat_max)
        );
    }
    if (batchDetailFilters.confidence_min) {
        filteredRecords = filteredRecords.filter(r => 
            r.prediction.confidence >= parseFloat(batchDetailFilters.confidence_min)
        );
    }
    if (batchDetailFilters.confidence_max) {
        filteredRecords = filteredRecords.filter(r => 
            r.prediction.confidence <= parseFloat(batchDetailFilters.confidence_max)
        );
    }
    if (batchDetailFilters.attack_type) {
        filteredRecords = filteredRecords.filter(r => 
            r.prediction.attack_type === batchDetailFilters.attack_type
        );
    }
    
    const totalCount = filteredRecords.length;
    const totalPages = Math.ceil(totalCount / pageSize);
    
    if (totalPages <= 1) {
        return '';  // 不显示分页控件
    }
    
    let html = '<div class="pagination-info">';
    html += `第 ${currentPage} / ${totalPages} 页</div><div class="pagination-buttons">`;
    
    // 上一页
    if (currentPage > 1) {
        html += `<button class="page-btn" onclick="changeBatchPage('${batchId}', ${currentPage - 1})">
            <i class="fas fa-chevron-left"></i> 上一页
        </button>`;
    }
    
    // 页码
    const startPage = Math.max(1, currentPage - 2);
    const endPage = Math.min(totalPages, currentPage + 2);
    
    if (startPage > 1) {
        html += `<button class="page-btn" onclick="changeBatchPage('${batchId}', 1)">1</button>`;
        if (startPage > 2) html += '<span class="page-ellipsis">...</span>';
    }
    
    for (let i = startPage; i <= endPage; i++) {
        html += `<button class="page-btn ${i === currentPage ? 'active' : ''}" 
                         onclick="changeBatchPage('${batchId}', ${i})">${i}</button>`;
    }
    
    if (endPage < totalPages) {
        if (endPage < totalPages - 1) html += '<span class="page-ellipsis">...</span>';
        html += `<button class="page-btn" onclick="changeBatchPage('${batchId}', ${totalPages})">${totalPages}</button>`;
    }
    
    // 下一页
    if (currentPage < totalPages) {
        html += `<button class="page-btn" onclick="changeBatchPage('${batchId}', ${currentPage + 1})">
            下一页 <i class="fas fa-chevron-right"></i>
        </button>`;
    }
    
    html += '</div>';
    return html;
}

// 渲染分页控件（主列表用）
function renderPaginationControls(totalCount, currentPage, batchId) {
    const pageSize = currentFilters.pageSize;
    const totalPages = Math.ceil(totalCount / pageSize);
    
    let html = `
        <div class="pagination-info">
            第 ${currentPage} / ${totalPages} 页
        </div>
        <div class="pagination-buttons">
    `;
    
    // 上一页按钮
    if (currentPage > 1) {
        html += `<button class="page-btn" onclick="changeBatchPage('${batchId}', ${currentPage - 1})">
            <i class="fas fa-chevron-left"></i> 上一页
        </button>`;
    }
    
    // 页码按钮（显示前后2页）
    const startPage = Math.max(1, currentPage - 2);
    const endPage = Math.min(totalPages, currentPage + 2);
    
    if (startPage > 1) {
        html += `<button class="page-btn" onclick="changeBatchPage('${batchId}', 1)">1</button>`;
        if (startPage > 2) {
            html += `<span class="page-ellipsis">...</span>`;
        }
    }
    
    for (let i = startPage; i <= endPage; i++) {
        html += `<button class="page-btn ${i === currentPage ? 'active' : ''}" 
                         onclick="changeBatchPage('${batchId}', ${i})">${i}</button>`;
    }
    
    if (endPage < totalPages) {
        if (endPage < totalPages - 1) {
            html += `<span class="page-ellipsis">...</span>`;
        }
        html += `<button class="page-btn" onclick="changeBatchPage('${batchId}', ${totalPages})">${totalPages}</button>`;
    }
    
    // 下一页按钮
    if (currentPage < totalPages) {
        html += `<button class="page-btn" onclick="changeBatchPage('${batchId}', ${currentPage + 1})">
            下一页 <i class="fas fa-chevron-right"></i>
        </button>`;
    }
    
    html += '</div>';
    return html;
}

// 切换批次详情页码
let cachedBatchRecords = {};
let currentBatchPage = {}; // 记录每个batch的当前页码

async function changeBatchPage(batchId, newPage) {
    // 检查弹窗是否已经打开
    const existingModal = document.getElementById('batchModal');
    const isModalOpen = existingModal && existingModal.classList.contains('show');
    
    // 使用缓存的记录数据，避免重复请求
    if (cachedBatchRecords[batchId]) {
        if (isModalOpen) {
            // 弹窗已打开，只更新内部内容（避免重新触发动画）
            updateBatchModalContent(batchId, cachedBatchRecords[batchId], newPage);
        } else {
            // 弹窗未打开，完整显示
            displayBatchModal(batchId, cachedBatchRecords[batchId], newPage);
        }
        currentBatchPage[batchId] = newPage;
    } else {
        // 如果缓存不存在，重新加载
        try {
            const response = await fetch(`/api/history/batch/${batchId}`);
            const data = await response.json();
            if (data.success) {
                cachedBatchRecords[batchId] = data.records;
                if (isModalOpen) {
                    updateBatchModalContent(batchId, data.records, newPage);
                } else {
                    displayBatchModal(batchId, data.records, newPage);
                }
                currentBatchPage[batchId] = newPage;
            }
        } catch (error) {
            utils.showNotification('加载页面失败: ' + error.message, 'error');
        }
    }
}

/**
 * 更新批次弹窗的内部内容（不触发整体动画）
 */
function updateBatchModalContent(batchId, records, currentPage) {
    // 更新记录列表
    const listContainer = document.getElementById(`batchRecordsList-${batchId}`);
    if (listContainer) {
        listContainer.innerHTML = renderBatchRecordsPaginated(records, currentPage, batchId);
        // 添加平滑过渡效果
        listContainer.style.opacity = '0';
        setTimeout(() => {
            listContainer.style.transition = 'opacity 0.3s ease';
            listContainer.style.opacity = '1';
        }, 10);
    }
    
    // 更新分页控件
    const paginationContainer = document.getElementById(`batchPagination-${batchId}`);
    if (paginationContainer) {
        paginationContainer.innerHTML = renderPaginationControlsForBatch(records, currentPage, batchId);
    }
    
    // 滚动到列表顶部
    const modalContent = document.querySelector('.batch-modal-content');
    if (modalContent) {
        const recordsSection = modalContent.querySelector('.batch-records-section');
        if (recordsSection) {
            recordsSection.scrollTop = 0;
        }
    }
}

// 切换批次详情筛选器显示
function toggleBatchDetailFilters() {
    const allFilters = document.querySelectorAll('.batch-detail-filters');
    allFilters.forEach(filter => {
        if (filter.style.display === 'none') {
            filter.style.display = 'flex';
        } else {
            filter.style.display = 'none';
        }
    });
}

// 更新批次详情筛选器
function updateBatchDetailFilter(filterKey, filterValue, batchId) {
    batchDetailFilters[filterKey] = filterValue;
    
    // 重新渲染记录列表和分页（回到第1页）
    if (cachedBatchRecords[batchId]) {
        // 使用统一的更新方法，避免触发弹窗动画
        updateBatchModalContent(batchId, cachedBatchRecords[batchId], 1);
        currentBatchPage[batchId] = 1;
    }
}

// 重置批次详情筛选器
function resetBatchDetailFilters(batchId) {
    batchDetailFilters = {
        type: '',
        threat_min: '',
        threat_max: '',
        confidence_min: '',
        confidence_max: '',
        attack_type: ''
    };
    
    // 重置所有select的值
    const filterContainer = document.getElementById(`batchDetailFilters-${batchId}`);
    if (filterContainer) {
        filterContainer.querySelectorAll('select').forEach(select => {
            select.value = '';
        });
    }
    
    // 重新渲染记录列表和分页（回到第1页）
    if (cachedBatchRecords[batchId]) {
        // 使用统一的更新方法，避免触发弹窗动画
        updateBatchModalContent(batchId, cachedBatchRecords[batchId], 1);
        currentBatchPage[batchId] = 1;
    }
}

// 关闭批次模态框
function closeBatchModal() {
    const modal = document.getElementById('batchModal');
    if (modal) {
        modal.classList.remove('show');
        setTimeout(() => {
            modal.remove();
        }, 300);
    }
}

// 点击模态框外部关闭
function closeBatchModalOnOutside(event) {
    if (event.target.id === 'batchModal') {
        closeBatchModal();
    }
}

// 显示单条记录详情（复用原有逻辑）
async function showRecordDetail(resultId) {
    try {
        const response = await fetch(`/api/history/${resultId}`);
        const data = await response.json();
        
        if (data.success) {
            displayDetailModal(data.result);
        } else {
            utils.showNotification('加载详情失败: ' + (data.error || '未知错误'), 'error');
        }
    } catch (error) {
        console.error('加载详情失败:', error);
        utils.showNotification('加载详情失败: ' + error.message, 'error');
    }
}

// 显示详情模态框（原有逻辑，略有调整）
function displayDetailModal(result) {
    const threatLevel = result.threat_analysis.threat_level;
    const threatClass = utils.getThreatLevelClass(threatLevel);
    const isAttack = result.prediction.label === 1;
    
    // 准备特征数据
    let featuresHtml = '';
    if (result.sample_features) {
        const featureKeys = Object.keys(result.sample_features);
        // 如果特征太多，只显示前30个
        const displayKeys = featureKeys.slice(0, 30);
        
        if (displayKeys.length > 0) {
            featuresHtml = `
                <div class="detail-section">
                    <h4><i class="fas fa-database"></i> 样本特征信息 (${displayKeys.length} 个特征)</h4>
                    <div class="features-grid">
                        ${displayKeys.map(key => {
                            let value = result.sample_features[key];
                            // 格式化数值
                            if (typeof value === 'number' && !Number.isInteger(value)) {
                                value = parseFloat(value.toFixed(4));
                            }
                            return `
                                <div class="feature-item">
                                    <span class="feature-key">${key}:</span>
                                    <span class="feature-value">${value}</span>
                                </div>
                            `;
                        }).join('')}
                    </div>
                </div>
            `;
        }
    }

    let html = `
        <div class="detail-modal" id="detailModal">
            <div class="detail-modal-content">
                <div class="detail-modal-header">
                    <h3><i class="fas fa-info-circle"></i> 检测详情 #${result.id}</h3>
                    <button class="btn-close-modal" onclick="closeDetailModal()">
                        <i class="fas fa-times"></i>
                    </button>
                </div>
                
                <div class="detail-modal-body">
                    <!-- 基本信息 -->
                    <div class="detail-section">
                        <h4><i class="fas fa-info"></i> 基本信息</h4>
                        <div class="detail-grid">
                            <div class="detail-item">
                                <span class="detail-label">检测时间:</span>
                                <span class="detail-value">${utils.formatDateTime(result.timestamp)}</span>
                            </div>
                            <div class="detail-item">
                                <span class="detail-label">样本索引:</span>
                                <span class="detail-value">${result.sample_index}</span>
                            </div>
                                <div class="detail-item">
                                    <span class="detail-label">文件ID:</span>
                                <span class="detail-value">${result.file_id || 'N/A'}</span>
                                </div>
                            <div class="detail-item">
                                <span class="detail-label">置信度:</span>
                                <span class="detail-value">${(result.prediction.confidence * 100).toFixed(1)}%</span>
                        </div>
                    </div>
                                            </div>
                    
                    <!-- 样本特征信息 -->
                    ${featuresHtml}
                    
                    <!-- 检测结果 -->
                    <div class="detail-section">
                        <h4><i class="fas fa-shield-alt"></i> 检测结果</h4>
                        <div class="detail-grid">
                            <div class="detail-item">
                                <span class="detail-label">检测类型:</span>
                                <span class="detail-value ${isAttack ? 'attack' : 'normal'}"
                                      style="${isAttack ? 'color: #ff4444 !important; font-weight: 700 !important;' : 'color: #4caf50 !important;'}">
                                    ${result.prediction.type}
                                </span>
                            </div>
                            <div class="detail-item">
                                <span class="detail-label">置信度:</span>
                                <span class="detail-value">${(result.prediction.confidence * 100).toFixed(2)}%</span>
                            </div>
                            ${result.prediction.attack_type ? `
                                <div class="detail-item">
                                    <span class="detail-label">攻击类型:</span>
                                    <span class="detail-value attack">${result.prediction.attack_type}</span>
                                </div>
                            ` : ''}
                        </div>
                    </div>
                    
                    <!-- 威胁分析 -->
                    <div class="detail-section">
                        <h4><i class="fas fa-exclamation-triangle"></i> 威胁分析</h4>
                        <div class="detail-grid">
                            <div class="detail-item">
                                <span class="detail-label">威胁得分:</span>
                                <span class="detail-value">${result.threat_analysis.threat_score}/100</span>
                            </div>
                            <div class="detail-item">
                                <span class="detail-label">威胁等级:</span>
                                <span class="threat-badge ${threatClass}">${threatLevel}</span>
                            </div>
                        </div>
                    </div>
                    
                    ${result.recommendations && result.recommendations.length > 0 ? `
                        <div class="detail-section">
                            <h4><i class="fas fa-lightbulb"></i> 处理建议</h4>
                            <ul class="recommendations-list">
                                ${result.recommendations.map(rec => `<li>${rec}</li>`).join('')}
                            </ul>
                        </div>
                    ` : ''}
                </div>
                
                <div class="detail-modal-footer">
                    <button class="btn-primary" onclick="closeDetailModal()">
                        <i class="fas fa-times"></i> 关闭
                    </button>
                </div>
            </div>
        </div>
    `;
    
    // 移除已存在的模态框
    const existingModal = document.getElementById('detailModal');
    if (existingModal) {
        existingModal.remove();
    }
    
    // 添加到页面
    document.body.insertAdjacentHTML('beforeend', html);
    
    // 显示动画
    setTimeout(() => {
        const modal = document.getElementById('detailModal');
        if (modal) {
            modal.classList.add('show');
        }
    }, 10);
}

// 关闭详情模态框
function closeDetailModal() {
    const modal = document.getElementById('detailModal');
    if (modal) {
        modal.classList.remove('show');
        setTimeout(() => {
            modal.remove();
        }, 300);
    }
}

// 导出单条记录报告
async function exportSingleReport(recordId) {
    try {
        utils.showNotification('正在生成报告...', 'info');
        
        // 获取记录详情
        const response = await fetch(`/api/history/${recordId}`);
        const data = await response.json();
        
        if (!data.success) {
            throw new Error(data.error || '获取记录失败');
        }
        
        // 调用报告生成API
        const reportResponse = await fetch('/api/report', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ result: data.result })
        });
        
        const reportData = await reportResponse.json();
        
        if (reportData.success) {
            // report_path 现在只是文件名，不需要再split
            window.open(`/api/download/report/${reportData.report_path}`, '_blank');
            utils.showNotification('报告生成成功！', 'success');
        } else {
            throw new Error(reportData.error || '报告生成失败');
        }
    } catch (error) {
        console.error('导出报告失败:', error);
        utils.showNotification('导出报告失败: ' + error.message, 'error');
    }
}

// 从历史记录导出批次报告
async function exportBatchReportFromHistory(batchId) {
    try {
        utils.showNotification('正在生成批量检测报告...', 'info');
        
        // 获取批次的所有记录
        const response = await fetch(`/api/history/batch/${batchId}`);
        const data = await response.json();
        
        if (!data.success) {
            throw new Error(data.error || '获取批次数据失败');
        }
        
        // 构建批量结果对象（模拟detect.js中的格式）
        const records = data.records;
        const totalCount = records.length;
        
        // 统计分析 - 使用与批次详情一致的判定逻辑
        const attackCount = records.filter(r => {
            const label = r.prediction.label;
            const type = r.prediction.type;
            const attackProb = r.prediction.probability_attack || 0;
            return label === 1 || label === '1' || type === '攻击' || attackProb > 0.5;
        }).length;
        const normalCount = totalCount - attackCount;
        const attackRate = totalCount > 0 ? ((attackCount / totalCount) * 100).toFixed(1) : '0.0';
        
        // 攻击类型分布
        const attackDistribution = {};
        records.forEach(r => {
            const label = r.prediction.label;
            const type = r.prediction.type;
            const attackProb = r.prediction.probability_attack || 0;
            const isAttack = label === 1 || label === '1' || type === '攻击' || attackProb > 0.5;
            
            if (isAttack && r.prediction.attack_type) {
                attackDistribution[r.prediction.attack_type] = 
                    (attackDistribution[r.prediction.attack_type] || 0) + 1;
            }
        });
        
        // 威胁等级分布
        const threatDistribution = {};
        records.forEach(r => {
            const level = r.threat_analysis.threat_level;
            threatDistribution[level] = (threatDistribution[level] || 0) + 1;
        });
        
        // Top威胁样本
        const sortedByThreat = [...records].sort((a, b) => 
            b.threat_analysis.threat_score - a.threat_analysis.threat_score
        );
        const topThreats = sortedByThreat.slice(0, 5).map((r, idx) => ({
            index: idx,
            result: r,
            threat_score: r.threat_analysis.threat_score,
            attack_type: r.prediction.attack_type || 'Unknown',
            confidence: r.prediction.confidence,
            probability_attack: r.prediction.probability_attack || 0
        }));
        
        // 构建batch_result对象
        const batchResult = {
            summary: {
                total_samples: totalCount,
                normal_count: normalCount,
                attack_count: attackCount,
                attack_rate: parseFloat(attackRate),
                attack_type_distribution: attackDistribution,
                threat_distribution: threatDistribution,
                top_threats: topThreats
            }
        };
        
        // 调用批量报告生成API
        const reportResponse = await fetch('/api/report/batch', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ batch_result: batchResult })
        });
        
        const reportData = await reportResponse.json();
        
        if (reportData.success) {
            window.open(`/api/download/report/${reportData.report_path}`, '_blank');
            utils.showNotification('批量检测报告生成成功！', 'success');
        } else {
            throw new Error(reportData.error || '报告生成失败');
        }
    } catch (error) {
        console.error('导出批量报告失败:', error);
        utils.showNotification('导出批量报告失败: ' + error.message, 'error');
    }
}

// 获取威胁等级样式类
function getThreatClass(score) {
    if (score >= 80) return 'threat-critical';
    if (score >= 60) return 'threat-high';
    if (score >= 40) return 'threat-medium';
    if (score >= 20) return 'threat-low';
    return 'threat-normal';
}

// 获取批次状态徽章
function getBatchStatusBadge(status) {
    const badges = {
        'completed': '<span class="status-badge status-completed"><i class="fas fa-check-circle"></i> 已完成</span>',
        'cancelled': '<span class="status-badge status-cancelled"><i class="fas fa-stop-circle"></i> 已取消</span>',
        'failed': '<span class="status-badge status-failed"><i class="fas fa-times-circle"></i> 失败</span>'
    };
    return badges[status] || '';
}

// 点击模态框外部关闭
document.addEventListener('click', function(e) {
    const detailModal = document.getElementById('detailModal');
    if (detailModal && e.target === detailModal) {
        closeDetailModal();
    }
});

// ========== 活动任务管理 ==========

/**
 * 加载活动任务（智能轮询版）
 */
async function loadActiveTasks() {
    try {
        const response = await fetch('/api/tasks/active');
        const data = await response.json();
        
        if (data.success) {
            const previousHasActiveTasks = hasActiveTasks;
            hasActiveTasks = data.tasks.length > 0;
            
            displayActiveTasks(data.tasks);
            
            // 如果任务状态发生变化，调整轮询频率
            if (previousHasActiveTasks !== hasActiveTasks) {
                adjustPollingInterval();
            }
        }
    } catch (error) {
        console.error('加载活动任务失败:', error);
    }
}

/**
 * 显示活动任务（优化版 - 增量更新，不打断动画）
 */
function displayActiveTasks(tasks) {
    const container = document.getElementById('activeTasksContainer');
    const tasksList = document.getElementById('activeTasksList');
    const tasksCount = document.getElementById('activeTasksCount');
    
    if (!container || !tasksList || !tasksCount) return;
    
    if (tasks.length === 0) {
        container.style.display = 'none';
        return;
    }
    
    container.style.display = 'block';
    tasksCount.textContent = tasks.length;
    
    // 获取现有任务卡片
    const existingCards = {};
    tasksList.querySelectorAll('.active-task-card').forEach(card => {
        const taskId = card.getAttribute('data-task-id');
        existingCards[taskId] = card;
    });
    
    // 当前任务ID集合
    const currentTaskIds = new Set(tasks.map(t => t.id));
    
    // 移除已完成/不存在的任务
    Object.keys(existingCards).forEach(taskId => {
        if (!currentTaskIds.has(taskId)) {
            existingCards[taskId].remove();
            delete existingCards[taskId];
        }
    });
    
    // 更新或创建任务卡片
    tasks.forEach(task => {
        if (existingCards[task.id]) {
            // 增量更新现有卡片（不破坏动画）
            updateTaskCard(existingCards[task.id], task);
        } else {
            // 创建新卡片
            const newCard = createTaskCard(task);
            tasksList.appendChild(newCard);
            existingCards[task.id] = newCard;
        }
    });
}

/**
 * 创建任务卡片
 */
function createTaskCard(task) {
    const card = document.createElement('div');
    card.className = 'active-task-card';
    card.setAttribute('data-task-id', task.id);
    
    card.innerHTML = `
        <div class="active-task-info">
            <div class="active-task-status">
                <span class="status-badge status-${task.status}">
                    <i class="fas fa-${task.status === 'running' ? 'cog fa-spin' : 'clock'}"></i>
                    <span class="status-text">${task.status === 'running' ? '检测中' : '等待中'}</span>
                </span>
                <span class="task-time">
                    启动于 ${formatTaskTime(task.created_at)}
                </span>
            </div>
            <div class="active-task-message">${task.message || '正在处理...'}</div>
            <div class="active-task-progress">
                <div class="progress-bar-container">
                    <div class="progress-bar-fill" style="width: ${task.progress}%"></div>
                    <div class="progress-bar-text">${task.progress}%</div>
                </div>
            </div>
        </div>
        <div class="active-task-actions">
            <button class="btn-stop-task" onclick="stopActiveTask('${task.id}')" title="停止任务">
                <i class="fas fa-stop"></i> 停止
            </button>
        </div>
    `;
    
    return card;
}

/**
 * 增量更新任务卡片（只更新变化的部分，保持动画连续）
 */
function updateTaskCard(card, task) {
    // 更新状态徽章
    const statusBadge = card.querySelector('.status-badge');
    if (statusBadge) {
        const newStatusClass = `status-${task.status}`;
        const oldStatusClass = Array.from(statusBadge.classList).find(c => c.startsWith('status-'));
        if (oldStatusClass !== newStatusClass) {
            statusBadge.classList.remove(oldStatusClass);
            statusBadge.classList.add(newStatusClass);
            
            const icon = statusBadge.querySelector('i');
            const statusText = statusBadge.querySelector('.status-text');
            if (icon) {
                icon.className = `fas fa-${task.status === 'running' ? 'cog fa-spin' : 'clock'}`;
            }
            if (statusText) {
                statusText.textContent = task.status === 'running' ? '检测中' : '等待中';
            }
        }
    }
    
    // 更新时间
    const taskTime = card.querySelector('.task-time');
    if (taskTime) {
        taskTime.textContent = `启动于 ${formatTaskTime(task.created_at)}`;
    }
    
    // 更新消息
    const messageDiv = card.querySelector('.active-task-message');
    if (messageDiv && messageDiv.textContent !== task.message) {
        messageDiv.textContent = task.message || '正在处理...';
    }
    
    // 更新进度（只更新宽度，不重建DOM）
    const progressFill = card.querySelector('.progress-bar-fill');
    const progressText = card.querySelector('.progress-bar-text');
    if (progressFill && progressText) {
        const currentProgress = parseInt(progressFill.style.width) || 0;
        const newProgress = task.progress;
        
        // 只在进度变化时更新（避免不必要的重绘）
        if (currentProgress !== newProgress) {
            progressFill.style.width = `${newProgress}%`;
            progressText.textContent = `${newProgress}%`;
        }
    }
}

/**
 * 启动活动任务轮询（智能频率）
 */
function startActiveTasksPolling() {
    // 清除现有定时器
    if (activeTasksPoller) {
        clearInterval(activeTasksPoller);
    }
    
    // 根据当前状态设置轮询间隔
    pollingInterval = hasActiveTasks ? FAST_POLLING : SLOW_POLLING;
    
    // 启动定时器
    activeTasksPoller = setInterval(async () => {
        await loadActiveTasks();
    }, pollingInterval);
}

/**
 * 调整轮询频率
 */
function adjustPollingInterval() {
    const newInterval = hasActiveTasks ? FAST_POLLING : SLOW_POLLING;
    
    // 如果间隔需要改变，重启定时器
    if (newInterval !== pollingInterval) {
        pollingInterval = newInterval;
        
        // 清除旧定时器
        if (activeTasksPoller) {
            clearInterval(activeTasksPoller);
        }
        
        // 启动新定时器
        activeTasksPoller = setInterval(async () => {
            await loadActiveTasks();
        }, pollingInterval);
        
        // 调试信息
        console.log(`[轮询] 切换到 ${hasActiveTasks ? '快速' : '慢速'} 模式: ${pollingInterval}ms`);
        
        // 如果从有任务变为无任务，刷新历史记录（显示新完成的任务）
        if (!hasActiveTasks) {
            loadBatchHistory();
        }
    }
}

/**
 * 停止活动任务
 */
async function stopActiveTask(taskId) {
    if (!confirm('确定要停止这个检测任务吗？')) {
        return;
    }
    
    try {
        const response = await fetch(`/api/task/cancel/${taskId}`, {
            method: 'POST'
        });
        const data = await response.json();
        
        if (data.success) {
            showToast('已发送停止请求', 'info');
            // 立即更新任务列表（会自动调整轮询频率）
            await loadActiveTasks();
            // 稍后刷新历史记录（因为停止的任务可能已经保存了部分结果）
            setTimeout(() => loadBatchHistory(), 1000);
        } else {
            showToast(data.error || '停止任务失败', 'error');
        }
    } catch (error) {
        console.error('停止任务失败:', error);
        showToast('网络错误', 'error');
    }
}

/**
 * 格式化任务时间
 */
function formatTaskTime(timestamp) {
    const date = new Date(timestamp * 1000);
    const now = new Date();
    const diff = Math.floor((now - date) / 1000); // 秒
    
    if (diff < 60) {
        return `${diff}秒前`;
    } else if (diff < 3600) {
        return `${Math.floor(diff / 60)}分钟前`;
    } else if (diff < 86400) {
        return `${Math.floor(diff / 3600)}小时前`;
    } else {
        return date.toLocaleString('zh-CN', {
            month: '2-digit',
            day: '2-digit',
            hour: '2-digit',
            minute: '2-digit'
        });
    }
}

/**
 * 显示Toast提示
 */
function showToast(message, type = 'info') {
    // 简单的toast实现
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    toast.style.cssText = `
        position: fixed;
        top: 20px;
        right: 20px;
        padding: 12px 24px;
        background: ${type === 'error' ? '#e74c3c' : type === 'info' ? '#3498db' : '#2ecc71'};
        color: white;
        border-radius: 4px;
        z-index: 10000;
        animation: slideIn 0.3s ease-out;
    `;
    document.body.appendChild(toast);
    
    setTimeout(() => {
        toast.style.animation = 'slideOut 0.3s ease-out';
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}
