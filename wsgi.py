#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
磐石之眼（FirmRock Vision）- 智能网络入侵检测与威胁分析系统 - WSGI入口
用于生产环境部署（Gunicorn、uWSGI等）
"""

import os
from pathlib import Path
from app import app, init_analyzer, register_all_routes, init_database

# 创建必要的目录
Path('reports').mkdir(exist_ok=True)
Path('static').mkdir(exist_ok=True)
Path('templates').mkdir(exist_ok=True)
Path('uploads').mkdir(exist_ok=True)

# 初始化数据库
init_database()

# 初始化分析器
init_success, init_message = init_analyzer()
if not init_success:
    print(f"[警告] {init_message}")
    print("服务器仍会启动，但检测功能可能不可用")
else:
    print(f"[OK] {init_message}")

# 注册所有路由
register_all_routes()

if __name__ == "__main__":
    # 获取端口（云端平台会通过环境变量提供）
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)

