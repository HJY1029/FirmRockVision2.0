// 首页JavaScript

document.addEventListener('DOMContentLoaded', function() {
    // 加载系统状态
    loadSystemStatus();
    
    // 每30秒更新一次状态
    setInterval(loadSystemStatus, 30000);
});

// 加载系统状态
async function loadSystemStatus() {
    try {
        const response = await fetch('/api/status');
        const data = await response.json();
        
        if (data.success) {
            // 更新模型数量
            document.getElementById('modelsCount').textContent = data.status.models_count || 0;
            
            // 更新检测记录数
            document.getElementById('historyCount').textContent = data.status.history_count || 0;
            
            // 更新系统状态
            const statusText = data.status.analyzer_initialized ? '就绪' : '未就绪';
            const statusElement = document.getElementById('systemStatusText');
            if (statusElement) {
                statusElement.textContent = statusText;
                statusElement.style.color = data.status.analyzer_initialized ? '#4caf50' : '#ff9800';
            }
        }
    } catch (error) {
        console.error('加载系统状态失败:', error);
    }
}

// 显示威胁分析功能介绍
function showThreatAnalysisInfo() {
    const html = `
        <div class="info-modal" id="infoModal">
            <div class="info-modal-content">
                <div class="info-modal-header">
                    <h3><i class="fas fa-chart-line"></i> 威胁分析功能</h3>
                    <button class="btn-close-modal" onclick="closeInfoModal()">
                        <i class="fas fa-times"></i>
                    </button>
                </div>
                
                <div class="info-modal-body">
                    <div class="info-section">
                        <h4><i class="fas fa-bullseye"></i> 功能概述</h4>
                        <p>威胁分析功能基于<strong>30个关键网络流量特征</strong>，采用多维度评估体系，对每个检测样本进行深度威胁分析和评分。</p>
                    </div>
                    
                    <div class="info-section">
                        <h4><i class="fas fa-cogs"></i> 分析维度</h4>
                        <ul class="info-list">
                            <li><strong>攻击类型识别：</strong>支持9种攻击类型分类（Fuzzers、Analysis、DoS等）</li>
                            <li><strong>威胁等级评估：</strong>严重、高、中、低、正常五级分类</li>
                            <li><strong>威胁得分计算：</strong>0-100分综合评分体系</li>
                            <li><strong>置信度分析：</strong>模型预测的可信度评估</li>
                            <li><strong>异常特征检测：</strong>识别网络流量中的异常行为模式</li>
                            <li><strong>风险指标标注：</strong>高风险行为模式的详细说明</li>
                        </ul>
                    </div>
                    
                    <div class="info-section">
                        <h4><i class="fas fa-map-signs"></i> 使用入口</h4>
                        <div class="entry-buttons">
                            <button class="btn-entry" onclick="window.location.href='/detect'">
                                <i class="fas fa-search"></i> 前往威胁检测页面
                            </button>
                            <button class="btn-entry secondary" onclick="window.location.href='/history'">
                                <i class="fas fa-history"></i> 查看历史分析结果
                            </button>
                        </div>
                        <p class="hint-text">💡 在检测页面上传数据后，系统会自动进行威胁分析并显示详细结果</p>
                    </div>
                </div>
            </div>
        </div>
    `;
    
    document.body.insertAdjacentHTML('beforeend', html);
    setTimeout(() => {
        const modal = document.getElementById('infoModal');
        if (modal) modal.classList.add('show');
    }, 10);
}

// 显示详细报告功能介绍
function showReportInfo() {
    const html = `
        <div class="info-modal" id="infoModal">
            <div class="info-modal-content">
                <div class="info-modal-header">
                    <h3><i class="fas fa-file-alt"></i> 详细报告功能</h3>
                    <button class="btn-close-modal" onclick="closeInfoModal()">
                        <i class="fas fa-times"></i>
                    </button>
                </div>
                
                <div class="info-modal-body">
                    <div class="info-section">
                        <h4><i class="fas fa-bullseye"></i> 功能概述</h4>
                        <p>系统可以自动生成<strong>完整的检测分析报告</strong>，包含威胁分析、异常特征、风险指标和处理建议，支持导出为TXT格式文件。</p>
                    </div>
                    
                    <div class="info-section">
                        <h4><i class="fas fa-file-text"></i> 报告内容</h4>
                        <ul class="info-list">
                            <li><strong>检测结果：</strong>攻击类型、置信度、检测时间</li>
                            <li><strong>威胁分析：</strong>威胁得分、威胁等级、严重程度评估</li>
                            <li><strong>异常特征：</strong>识别出的异常网络特征及其风险得分</li>
                            <li><strong>风险指标：</strong>高风险行为模式的详细说明</li>
                            <li><strong>处理建议：</strong>针对性的安全响应和防护建议</li>
                            <li><strong>批量统计：</strong>批量检测时提供攻击分布、威胁Top5等</li>
                        </ul>
                    </div>
                    
                    <div class="info-section">
                        <h4><i class="fas fa-map-signs"></i> 导出报告入口</h4>
                        <div class="entry-list">
                            <div class="entry-item">
                                <strong>单次检测报告：</strong>
                                <p>在检测结果页面点击"生成详细报告"按钮</p>
                            </div>
                            <div class="entry-item">
                                <strong>批量检测报告：</strong>
                                <p>在批量检测结果底部点击"导出批量检测报告"按钮</p>
                            </div>
                            <div class="entry-item">
                                <strong>历史记录报告：</strong>
                                <p>在检测历史页面，单条记录或批次记录都可以点击"导出报告"按钮</p>
                            </div>
                        </div>
                        <div class="entry-buttons">
                            <button class="btn-entry" onclick="window.location.href='/detect'">
                                <i class="fas fa-search"></i> 前往检测页面
                            </button>
                            <button class="btn-entry secondary" onclick="window.location.href='/history'">
                                <i class="fas fa-history"></i> 前往历史页面
                            </button>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    `;
    
    document.body.insertAdjacentHTML('beforeend', html);
    setTimeout(() => {
        const modal = document.getElementById('infoModal');
        if (modal) modal.classList.add('show');
    }, 10);
}

// 关闭信息模态框
function closeInfoModal() {
    const modal = document.getElementById('infoModal');
    if (modal) {
        modal.classList.remove('show');
        setTimeout(() => modal.remove(), 300);
    }
}

