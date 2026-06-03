// 检测页面JavaScript

document.addEventListener('DOMContentLoaded', function () {
    // 状态变量
    let currentTempFileId = null;
    let currentTaskId = null;
    let pollInterval = null;

    // 标签页切换
    const tabButtons = document.querySelectorAll('.tab-btn');
    const tabContents = document.querySelectorAll('.tab-content');
    
    tabButtons.forEach(button => {
        button.addEventListener('click', function () {
            const targetTab = this.getAttribute('data-tab');
            
            // 更新按钮状态
            tabButtons.forEach(btn => btn.classList.remove('active'));
            this.classList.add('active');
            
            // 更新内容显示
            tabContents.forEach(content => {
                content.classList.remove('active');
                if (content.id === `${targetTab}-tab`) {
                    content.classList.add('active');
                }
            });
        });
    });
    
    // 单样本检测表单提交
    const singleForm = document.getElementById('singleDetectForm');
    if (singleForm) {
        // ... (保持原有的单样本检测逻辑不变) ...
        const submitButton = singleForm.querySelector('button[type="submit"]');
        if (submitButton) {
            submitButton.style.pointerEvents = 'auto';
            submitButton.style.zIndex = '100';
            submitButton.style.position = 'relative';
        }
        
        singleForm.addEventListener('submit', async function (e) {
            e.preventDefault();
            
            const formData = new FormData(singleForm);
            const data = {};
            formData.forEach((value, key) => {
                const numValue = parseFloat(value);
                data[key] = isNaN(numValue) ? value : numValue;
            });
            
            const resultSection = document.getElementById('resultSection');
            const resultContent = document.getElementById('resultContent');
            resultSection.style.display = 'block';
            utils.showLoading(resultContent);
            
            try {
                const response = await fetch('/api/detect', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(data)
                });
                
                const result = await response.json();
                
                if (result.success) {
                    displayDetectionResult(result.result);
                    utils.showNotification('检测完成！', 'success');
                } else {
                    throw new Error(result.error || '检测失败');
                }
            } catch (error) {
                resultContent.innerHTML = `<div class="error-message"><p>检测失败: ${error.message}</p></div>`;
                utils.showNotification('检测失败: ' + error.message, 'error');
            }
        });
    }
    
    // --- 批量检测新流程 ---

    // 1. 文件上传与预览
    const fileInput = document.getElementById('csvFile');
    const uploadArea = document.getElementById('uploadArea');

    if (fileInput && uploadArea) {
        // 绑定点击上传
        uploadArea.addEventListener('click', (e) => {
            if (e.target !== fileInput) fileInput.click();
        });

        fileInput.addEventListener('change', async function (e) {
            if (this.files && this.files.length > 0) {
                const file = this.files[0];
                updateUploadAreaDisplay(file.name);

                // 立即触发预览
                await handleFilePreview(file);
            }
        });

        // 拖拽支持 (保持原有逻辑)
        uploadArea.addEventListener('dragover', (e) => {
            e.preventDefault();
            uploadArea.style.borderColor = 'var(--primary-color)';
            uploadArea.style.background = 'rgba(0, 212, 255, 0.1)';
        });

        uploadArea.addEventListener('dragleave', (e) => {
            e.preventDefault();
            uploadArea.style.borderColor = 'rgba(0, 212, 255, 0.5)';
            uploadArea.style.background = 'transparent';
        });

        uploadArea.addEventListener('drop', async (e) => {
            e.preventDefault();
            uploadArea.style.borderColor = 'rgba(0, 212, 255, 0.5)';
            uploadArea.style.background = 'transparent';

            if (e.dataTransfer.files.length > 0) {
                const file = e.dataTransfer.files[0];
                if (file.name.endsWith('.csv')) {
                    fileInput.files = e.dataTransfer.files;
                    updateUploadAreaDisplay(file.name);
                    await handleFilePreview(file);
                } else {
                    utils.showNotification('请上传CSV文件', 'warning');
                }
            }
        });
                    }

    // 处理文件预览
    async function handleFilePreview(file) {
                const formData = new FormData();
        formData.append('file', file);

        utils.showNotification('正在分析文件...', 'info');
                
                try {
            const response = await fetch('/api/file/preview', {
                        method: 'POST',
                body: formData
                    });
                    
                    const result = await response.json();
                    
                    if (result.success) {
                currentTempFileId = result.temp_file_id;
                showPreviewStep(result.info, file.name);
                    } else {
                throw new Error(result.error || '文件预览失败');
                    }
                } catch (error) {
            console.error(error);
            utils.showNotification('文件分析失败: ' + error.message, 'error');
            resetUpload();
        }
    }

    // 显示预览界面
    function showPreviewStep(info, fileName) {
        document.getElementById('uploadStep').style.display = 'none';
        document.getElementById('previewStep').style.display = 'block';
        document.getElementById('resultSection').style.display = 'none';

        document.getElementById('previewFileName').textContent = fileName;
        document.getElementById('previewFileSize').textContent = info.file_size_formatted;
        document.getElementById('previewTotalRows').textContent = info.is_estimated_rows ? `约 ${info.total_rows} 行 (估算)` : `${info.total_rows} 行`;
        document.getElementById('previewFormat').textContent = info.is_unsw_format ? 'UNSW-NB15 原始格式 (49列)' : `自定义格式 (${info.columns.length}列)`;
            
        // 自动调整默认行数
        const recommendedRows = Math.min(info.total_rows || 1000, 5000);
        document.getElementById('settingNumRows').value = recommendedRows;
    }

    // 2. 取消预览 / 重置
    document.getElementById('btnCancelPreview').addEventListener('click', resetUpload);

    function resetUpload() {
        document.getElementById('uploadStep').style.display = 'block';
        document.getElementById('previewStep').style.display = 'none';
        document.getElementById('progressStep').style.display = 'none';
        fileInput.value = ''; // 清空文件选择
        updateUploadAreaDisplay(''); // 重置显示文本
        currentTempFileId = null;
    }

    // 3. 启动任务
    document.getElementById('btnStartTask').addEventListener('click', async () => {
        if (!currentTempFileId) return;

        const settings = {
            start_row: parseInt(document.getElementById('settingStartRow').value) || 0,
            num_rows: parseInt(document.getElementById('settingNumRows').value) || 1000
        };

        try {
            const response = await fetch('/api/detect/batch/start', {
                    method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    temp_file_id: currentTempFileId,
                    settings: settings
                })
            });
                
                const result = await response.json();
                
                if (result.success) {
                currentTaskId = result.task_id;
                startProgressPolling(result.task_id);
                } else {
                throw new Error(result.error || '启动任务失败');
                }
            } catch (error) {
            utils.showNotification('启动失败: ' + error.message, 'error');
        }
    });

    // 4. 进度轮询
    function startProgressPolling(taskId) {
        document.getElementById('previewStep').style.display = 'none';
        document.getElementById('progressStep').style.display = 'block';

        // 重置进度条
        updateProgressBar(0, '初始化任务...');

        if (pollInterval) clearInterval(pollInterval);

        pollInterval = setInterval(async () => {
            try {
                const response = await fetch(`/api/task/status/${taskId}`);
                const data = await response.json();

                if (data.success) {
                    const status = data.status;
                    updateProgressBar(status.progress, status.message);

                    if (status.status === 'completed') {
                        clearInterval(pollInterval);
                        utils.showNotification('检测任务完成', 'success');
                        setTimeout(() => {
                            document.getElementById('progressStep').style.display = 'none';
                            displayBatchResult(status.result, status.result);
                        }, 500);
                    } else if (status.status === 'failed') {
                        clearInterval(pollInterval);
                        utils.showNotification('任务失败: ' + status.error, 'error');
                        document.getElementById('progressStep').innerHTML = `
                    <div class="error-message">
                        <i class="fas fa-exclamation-triangle"></i>
                                <p>任务失败: ${status.error}</p>
                                <button class="btn-secondary" onclick="location.reload()">重试</button>
                    </div>
                `;
                    } else if (status.status === 'cancelled') {
                        clearInterval(pollInterval);
                        utils.showNotification('任务已停止', 'warning');
                        // 如果有部分结果，显示它
                        if (status.result && status.result.partial_results) {
                            displayBatchResult(status.result, status.result);
                        }
                    }
                }
            } catch (e) {
                console.error('Poll error', e);
            }
        }, 1000);
    }

    function updateProgressBar(percent, text) {
        const bar = document.getElementById('taskProgressBar');
        const txtStatus = document.getElementById('taskStatusText');
        const txtPercent = document.getElementById('taskPercentText');

        if (bar) bar.style.width = `${percent}%`;
        if (txtStatus) txtStatus.textContent = text;
        if (txtPercent) txtPercent.textContent = `${Math.round(percent)}%`;
    }

    // 5. 停止任务
    document.getElementById('btnStopTask').addEventListener('click', async () => {
        if (!currentTaskId) return;

        if (!confirm('确定要停止当前检测任务吗？已处理的数据将被保存。')) return;

        try {
            await fetch(`/api/task/cancel/${currentTaskId}`, { method: 'POST' });
            // 轮询会处理后续状态更新
            document.getElementById('taskStatusText').textContent = '正在停止...';
        } catch (e) {
            console.error(e);
        }
    });

    // 辅助函数
    function updateUploadAreaDisplay(fileName) {
        if (!uploadArea) return;
            const icon = uploadArea.querySelector('i');
            const text = uploadArea.querySelector('p');
        if (fileName) {
                icon.className = 'fas fa-file-csv';
                text.textContent = `已选择: ${fileName}`;
                text.style.color = 'var(--primary-color)';
        } else {
            icon.className = 'fas fa-cloud-upload-alt';
            text.textContent = '点击或拖拽文件到此处上传';
            text.style.color = '';
        }
    }
});

// 显示检测结果 (保持原有逻辑)
function displayDetectionResult(result) {
    const resultContent = document.getElementById('resultContent');
    const threatLevel = result.threat_analysis.threat_level;
    const threatScore = result.threat_analysis.threat_score;
    const threatClass = utils.getThreatLevelClass(threatLevel);
    
    let html = `
        <div class="result-card">
            <div class="result-header">
                <h4><i class="fas fa-shield-alt"></i> 检测结果</h4>
                <span class="threat-badge ${threatClass}">${threatLevel}</span>
            </div>
            
            <div class="result-body">
                <div class="result-item">
                    <strong>检测类型:</strong>
                    <span class="result-value ${result.prediction.label === 1 ? 'attack' : 'normal'}">
                        ${result.prediction.type}
                    </span>
                </div>
                
                <div class="result-item">
                    <strong>置信度:</strong>
                    <span class="result-value">${(result.prediction.confidence * 100).toFixed(2)}%</span>
                </div>
                
                ${result.prediction.attack_type ? `
                    <div class="result-item">
                        <strong>攻击类型:</strong>
                        <span class="result-value attack">${result.prediction.attack_type}</span>
                    </div>
                ` : ''}
                
                <div class="result-item">
                    <strong>威胁得分:</strong>
                    <span class="result-value threat-score">${threatScore}/100</span>
                </div>
            </div>
            
            ${result.threat_analysis.anomalous_features && result.threat_analysis.anomalous_features.length > 0 ? `
                <div class="anomalous-features">
                    <h5><i class="fas fa-exclamation-triangle"></i> 异常特征 (${result.threat_analysis.anomalous_features.length})</h5>
                    <ul>
                        ${result.threat_analysis.anomalous_features.slice(0, 5).map(feat => `
                            <li>
                                <strong>${feat.feature}:</strong> ${feat.value}
                                <span class="risk-score">(风险: ${feat.risk_score.toFixed(2)})</span>
                            </li>
                        `).join('')}
                    </ul>
                </div>
            ` : ''}
            
            ${result.recommendations && result.recommendations.length > 0 ? `
                <div class="recommendations">
                    <h5><i class="fas fa-lightbulb"></i> 处理建议</h5>
                    <ul>
                        ${result.recommendations.map(rec => `<li>${rec}</li>`).join('')}
                    </ul>
                </div>
            ` : ''}
            
            <div class="result-actions">
                <button class="btn-primary" onclick="generateReport(${JSON.stringify(result).replace(/"/g, '&quot;')})">
                    <i class="fas fa-file-alt"></i> 生成详细报告
                </button>
            </div>
        </div>
    `;
    
    resultContent.innerHTML = html;
}

// 显示批量检测结果 (重构版 - 使用项目风格)
function displayBatchResult(result, responseData = {}) {
    const resultContent = document.getElementById('resultContent');
    const resultSection = document.getElementById('resultSection');
    resultSection.style.display = 'block';
    
    if (!result.summary) {
        resultContent.innerHTML = `<div class="error-message"><p>未获取到检测结果摘要</p></div>`;
        return;
    }

        const summary = result.summary;
        
    // 主摘要卡片
        let html = `
        <div class="result-card batch-summary-card">
            <div class="result-header">
                <h4><i class="fas fa-chart-bar"></i> 批量检测摘要</h4>
                <span class="threat-badge ${summary.attack_count > 0 ? 'threat-high' : 'threat-low'}">
                    ${summary.attack_count > 0 ? '发现威胁' : '安全'}
                </span>
            </div>
                
            <div class="batch-stats-grid">
                <div class="stat-card">
                    <div class="stat-icon"><i class="fas fa-database"></i></div>
                    <div class="stat-content">
                        <div class="stat-value">${summary.total_samples}</div>
                        <div class="stat-label">总样本数</div>
                    </div>
                </div>
                
                <div class="stat-card stat-normal">
                    <div class="stat-icon"><i class="fas fa-check-circle"></i></div>
                    <div class="stat-content">
                        <div class="stat-value">${summary.normal_count}</div>
                        <div class="stat-label">正常流量</div>
                    </div>
                    </div>
                
                <div class="stat-card stat-attack">
                    <div class="stat-icon"><i class="fas fa-exclamation-triangle"></i></div>
                    <div class="stat-content">
                        <div class="stat-value">${summary.attack_count}</div>
                        <div class="stat-label">攻击流量</div>
                    </div>
                    </div>
                
                <div class="stat-card">
                    <div class="stat-icon"><i class="fas fa-percentage"></i></div>
                    <div class="stat-content">
                        <div class="stat-value">${summary.attack_rate}%</div>
                        <div class="stat-label">攻击率</div>
                    </div>
                    </div>
                </div>
                
                ${summary.attack_type_distribution && Object.keys(summary.attack_type_distribution).length > 0 ? `
                <div class="attack-distribution-section">
                    <h5><i class="fas fa-list-alt"></i> 攻击类型分布</h5>
                    <div class="attack-type-list">
                            ${Object.entries(summary.attack_type_distribution).map(([type, count]) => `
                            <div class="attack-type-item">
                                <span class="type-name">${type}</span>
                                <span class="type-count">${count} 次</span>
                            </div>
                            `).join('')}
                    </div>
                    </div>
                ` : ''}
                    </div>
    `;

    // 如果有高威胁样本，展示详细信息
    if (summary.top_threats && summary.top_threats.length > 0) {
        html += `
            <div class="result-card top-threats-card">
                <div class="result-header">
                    <h4><i class="fas fa-shield-virus"></i> 高威胁样本详情 (Top ${summary.top_threats.length})</h4>
                    </div>
                <div class="threats-list">
                    ${summary.top_threats.map((threat, idx) => {
            const r = threat.result;
            const threatLevel = r.threat_analysis.threat_level;
            const threatClass = utils.getThreatLevelClass(threatLevel);

            return `
                            <div class="threat-item">
                                <div class="threat-header">
                                    <span class="threat-number">#${threat.index + 1}</span>
                                    <span class="threat-badge ${threatClass}">${threatLevel}</span>
                                    <span class="threat-score">${threat.threat_score}/100</span>
                            </div>
                                <div class="threat-body">
                                    <div class="threat-info">
                                        <strong>攻击类型:</strong> 
                                        <span class="attack-type-badge">${threat.attack_type}</span>
                            </div>
                                    <div class="threat-info">
                                        <strong>置信度:</strong> 
                                        <span>${(threat.confidence * 100).toFixed(2)}%</span>
                            </div>
                                    <div class="threat-info">
                                        <strong>攻击概率:</strong> 
                                        <span class="${threat.probability_attack > 0.7 ? 'high-prob' : ''}">${(threat.probability_attack * 100).toFixed(2)}%</span>
                            </div>
                            </div>
                        </div>
                        `;
        }).join('')}
                            </div>
                    </div>
        `;
    }

    // 添加导出报告按钮
    html += `
        <div class="batch-result-actions">
            <button class="btn-primary" onclick="exportBatchReport(${JSON.stringify(result).replace(/"/g, '&quot;')})">
                <i class="fas fa-file-download"></i> 导出批量检测报告
            </button>
            </div>
        `;
        
        resultContent.innerHTML = html;
}

// 生成报告（单次检测）
async function generateReport(result) {
    try {
        const response = await fetch('/api/report', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ result: result })
        });
        
        const data = await response.json();
        
        if (data.success) {
            // report_path 现在只是文件名，不需要再split
            window.open(`/api/download/report/${data.report_path}`, '_blank');
            utils.showNotification('报告生成成功！', 'success');
        } else {
            throw new Error(data.error || '报告生成失败');
        }
    } catch (error) {
        utils.showNotification('报告生成失败: ' + error.message, 'error');
    }
}

// 导出批量检测报告
async function exportBatchReport(batchResult) {
    try {
        utils.showNotification('正在生成批量检测报告...', 'info');

        const response = await fetch('/api/report/batch', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ batch_result: batchResult })
        });

        const data = await response.json();

        if (data.success) {
            // report_path 现在只是文件名，不需要再split
            window.open(`/api/download/report/${data.report_path}`, '_blank');
            utils.showNotification('批量检测报告生成成功！', 'success');
        } else {
            throw new Error(data.error || '报告生成失败');
        }
    } catch (error) {
        console.error('导出批量报告失败:', error);
        utils.showNotification('导出批量报告失败: ' + error.message, 'error');
    }
}
