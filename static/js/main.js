// 主JavaScript文件 - 通用功能

// 侧边栏切换
document.addEventListener('DOMContentLoaded', function() {
    const sidebarToggle = document.getElementById('sidebarToggle');
    const sidebar = document.getElementById('sidebar');
    const mainContent = document.getElementById('mainContent');
    
    if (sidebarToggle) {
        sidebarToggle.addEventListener('click', function() {
            sidebar.classList.toggle('open');
        });
    }
    
    // 点击外部关闭侧边栏（移动端）
    if (window.innerWidth <= 768) {
        mainContent.addEventListener('click', function() {
            if (sidebar.classList.contains('open')) {
                sidebar.classList.remove('open');
            }
        });
    }
    
    // 窗口大小改变时调整侧边栏
    window.addEventListener('resize', function() {
        if (window.innerWidth > 768) {
            sidebar.classList.remove('open');
        }
    });
});

// 工具函数
const utils = {
    // 格式化日期时间
    formatDateTime: function(dateString) {
        if (!dateString) return '未知时间';
        
        // SQLite返回的时间格式可能是 'YYYY-MM-DD HH:MM:SS'，需要转换为ISO格式
        let date;
        if (dateString.includes('T')) {
            // 已经是ISO格式
            date = new Date(dateString);
        } else if (dateString.match(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/)) {
            // SQLite格式 'YYYY-MM-DD HH:MM:SS'，将其视为本地时间
            date = new Date(dateString.replace(' ', 'T'));
        } else {
            // 尝试直接解析
            date = new Date(dateString);
        }
        
        // 检查日期是否有效
        if (isNaN(date.getTime())) {
            return dateString; // 如果解析失败，返回原始字符串
        }
        
        // 格式化为本地时间字符串
        const year = date.getFullYear();
        const month = String(date.getMonth() + 1).padStart(2, '0');
        const day = String(date.getDate()).padStart(2, '0');
        const hours = String(date.getHours()).padStart(2, '0');
        const minutes = String(date.getMinutes()).padStart(2, '0');
        const seconds = String(date.getSeconds()).padStart(2, '0');
        
        return `${year}/${month}/${day} ${hours}:${minutes}:${seconds}`;
    },
    
    // 获取威胁等级类名
    getThreatLevelClass: function(level) {
        const levelMap = {
            '严重': 'critical',
            '高': 'high',
            '中': 'medium',
            '低': 'low',
            '正常': 'normal'
        };
        return levelMap[level] || 'normal';
    },
    
    // 显示通知
    showNotification: function(message, type = 'info') {
        // 创建通知元素
        const notification = document.createElement('div');
        notification.className = `notification notification-${type}`;
        notification.textContent = message;
        
        // 添加到页面
        document.body.appendChild(notification);
        
        // 显示动画
        setTimeout(() => {
            notification.classList.add('show');
        }, 10);
        
        // 自动移除
        setTimeout(() => {
            notification.classList.remove('show');
            setTimeout(() => {
                document.body.removeChild(notification);
            }, 300);
        }, 3000);
    },
    
    // 显示加载状态
    showLoading: function(element) {
        if (element) {
            element.innerHTML = '<div class="loading"><i class="fas fa-spinner fa-spin"></i> 加载中...</div>';
        }
    },
    
    // 隐藏加载状态
    hideLoading: function(element) {
        if (element && element.querySelector('.loading')) {
            element.querySelector('.loading').remove();
        }
    }
};

// 添加通知样式
const style = document.createElement('style');
style.textContent = `
    .notification {
        position: fixed;
        top: 20px;
        right: 20px;
        padding: 15px 25px;
        border-radius: 8px;
        color: white;
        font-weight: 500;
        z-index: 10000;
        opacity: 0;
        transform: translateX(100%);
        transition: all 0.3s ease;
    }
    
    .notification.show {
        opacity: 1;
        transform: translateX(0);
    }
    
    .notification-info {
        background: linear-gradient(135deg, #00d4ff, #00ff88);
    }
    
    .notification-success {
        background: linear-gradient(135deg, #00ff88, #4caf50);
    }
    
    .notification-error {
        background: linear-gradient(135deg, #ff4444, #ff6b6b);
    }
    
    .notification-warning {
        background: linear-gradient(135deg, #ff9800, #ffc107);
    }
`;
document.head.appendChild(style);

