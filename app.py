#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
磐石之眼（FirmRock Vision）- 智能网络入侵检测与威胁分析系统 - Web平台
Flask Web应用主文件（重构版）
"""

from flask import Flask, render_template, jsonify
from pathlib import Path
from detection_analyzer import DetectionAnalyzer
from db_handler import init_database, get_system_stats
from routes.detect import register_detect_routes
from routes.history import register_history_routes
from routes.report import register_report_routes

import os
import sys
import signal
import atexit
from concurrent.futures import ThreadPoolExecutor
import threading
import time
import uuid

app = Flask(__name__)

app.secret_key = os.environ.get('SECRET_KEY', 'your-secret-key-change-this-in-production')

app.config['MAX_CONTENT_LENGTH'] = int(os.environ.get('MAX_CONTENT_LENGTH', 200 * 1024 * 1024))
app.config['UPLOAD_FOLDER'] = os.environ.get('UPLOAD_FOLDER', 'uploads')
app.config['REQUEST_TIMEOUT'] = int(os.environ.get('REQUEST_TIMEOUT', 600))

if os.environ.get('FLASK_ENV') == 'production':
    app.config['DEBUG'] = False
else:
    app.config['DEBUG'] = os.environ.get('FLASK_DEBUG', 'False').lower() == 'true'

analyzer = None

class TaskManager:
    def __init__(self, max_workers=2):
        self.executor = ThreadPoolExecutor(max_workers=max_workers)
        self.tasks = {}
        self.lock = threading.Lock()
        
    def submit_task(self, task_func, *args, **kwargs):
        """提交任务"""
        task_id = str(uuid.uuid4())
        
        with self.lock:
            self.tasks[task_id] = {
                'id': task_id,
                'status': 'pending',
                'progress': 0,
                'message': '等待执行...',
                'created_at': time.time(),
                'result': None,
                'error': None,
                'should_stop': False
            }
        
        def wrapped_task():
            if self.tasks[task_id].get('should_stop'):
                self._update_task_status(task_id, 'cancelled', message='任务已取消')
                return
            
            try:
                self._update_task_status(task_id, 'running', message='正在初始化...')
                result = task_func(task_id, self, *args, **kwargs)
                self._update_task_status(task_id, 'completed', result=result, progress=100, message='任务完成')
            except Exception as e:
                import traceback
                error_trace = traceback.format_exc()
                print(f"任务 {task_id} 失败: {str(e)}\n{error_trace}")
                self._update_task_status(task_id, 'failed', error=str(e), message='任务失败')

        self.executor.submit(wrapped_task)
        return task_id
    
    def get_task_status(self, task_id):
        """获取任务状态"""
        with self.lock:
            return self.tasks.get(task_id)
            
    def update_progress(self, task_id, progress, message=None):
        """更新任务进度"""
        with self.lock:
            if task_id in self.tasks:
                if self.tasks[task_id].get('should_stop'):
                    return False
                
                self.tasks[task_id]['progress'] = progress
                if message:
                    self.tasks[task_id]['message'] = message
                return True
        return False
        
    def cancel_task(self, task_id):
        """取消/停止任务"""
        with self.lock:
            if task_id in self.tasks:
                status = self.tasks[task_id]['status']
                if status in ['pending', 'running']:
                    self.tasks[task_id]['should_stop'] = True
                    self.tasks[task_id]['message'] = '正在停止...'
                    return True
        return False

    def _update_task_status(self, task_id, status, result=None, error=None, progress=None, message=None):
        """内部方法：更新状态"""
        with self.lock:
            if task_id in self.tasks:
                self.tasks[task_id]['status'] = status
                if result is not None:
                    self.tasks[task_id]['result'] = result
                if error is not None:
                    self.tasks[task_id]['error'] = error
                if progress is not None:
                    self.tasks[task_id]['progress'] = progress
                if message is not None:
                    self.tasks[task_id]['message'] = message

    def get_active_tasks(self):
        """获取所有活动任务（pending和running状态）"""
        with self.lock:
            active = []
            for task_id, task_info in self.tasks.items():
                if task_info['status'] in ['pending', 'running']:
                    active.append(task_info.copy())
            return active
    
    def shutdown(self):
        """关闭任务管理器"""
        self.executor.shutdown(wait=False)

task_manager = TaskManager()

def on_exit():
    print("正在关闭任务管理器...")
    task_manager.shutdown()

atexit.register(on_exit)

@app.errorhandler(413)
def request_entity_too_large(error):
    """处理文件过大错误"""
    return jsonify({
        'success': False,
        'error': '文件过大，最大支持200MB'
    }), 413

@app.errorhandler(400)
def bad_request(error):
    """处理请求错误"""
    return jsonify({
        'success': False,
        'error': f'请求错误: {str(error)}'
    }), 400


def init_analyzer():
    """初始化检测分析器"""
    global analyzer
    try:
        analyzer = DetectionAnalyzer()
        if len(analyzer.predictor.models) == 0:
            return False, "未找到训练好的模型，请先运行 train_models.py"
        return True, f"已加载 {len(analyzer.predictor.models)} 个模型"
    except Exception as e:
        return False, f"初始化失败: {str(e)}"


def get_analyzer_status():
    """获取分析器状态"""
    global analyzer
    if analyzer is None:
        init_success, init_message = init_analyzer()
        return init_success, init_message
    return True, f"已加载 {len(analyzer.predictor.models)} 个模型"

@app.route('/')
def index():
    """首页"""
    init_success, init_message = get_analyzer_status()
    return render_template('index.html', init_success=init_success, init_message=init_message)

@app.route('/detect')
def detect_page():
    """检测页面"""
    init_success, _ = get_analyzer_status()
    return render_template('detect.html', init_success=init_success)

@app.route('/history')
def history_page():
    """历史记录页面"""
    init_success, _ = get_analyzer_status()
    return render_template('history.html', init_success=init_success)


def register_all_routes():
    """注册所有API路由"""
    global analyzer, task_manager
    register_detect_routes(app, analyzer, task_manager)
    register_history_routes(app, analyzer)
    register_report_routes(app, analyzer)


def signal_handler(signum, frame):
    """处理Ctrl+C信号，优雅关闭"""
    print("\n\n正在优雅关闭服务器...")
    print("正在停止任务管理器...")
    task_manager.shutdown()
    print("服务器已关闭。")
    sys.exit(0)

if __name__ == '__main__':
    signal.signal(signal.SIGINT, signal_handler)
    if hasattr(signal, 'SIGTERM'):
        signal.signal(signal.SIGTERM, signal_handler)
    
    Path('reports').mkdir(exist_ok=True)
    Path('static').mkdir(exist_ok=True)
    Path('templates').mkdir(exist_ok=True)
    Path('uploads').mkdir(exist_ok=True)
    
    init_database()
    
    init_success, init_message = init_analyzer()
    
    register_all_routes()
    
    import socket
    port = int(os.environ.get('PORT', 5000))
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(('0.0.0.0', port))
        sock.close()
    except OSError:
        print(f"\n[警告] 端口 {port} 已被占用，改用端口 5001")
        port = 5001
    
    print("\n" + "="*80)
    print(" " * 20 + "磐石之眼（FirmRock Vision）- 智能网络入侵检测与威胁分析系统")
    print("="*80)
    print(f"\n系统状态: {init_message}")
    print(f"数据库: detection.db")
    print(f"任务管理器: 已启动 (2 worker threads)")
    print("\n启动Web服务器...")
    print(f"访问地址: http://127.0.0.1:{port}")
    print("\n按 Ctrl+C 停止服务器")
    print("="*80)
    
    port = int(os.environ.get('PORT', port))
    debug_mode = app.config['DEBUG']
    
    try:
        app.run(debug=debug_mode, host='0.0.0.0', port=port, use_reloader=False)
    except KeyboardInterrupt:
        signal_handler(None, None)
