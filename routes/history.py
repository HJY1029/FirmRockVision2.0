#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
历史记录相关API路由
"""

from flask import request, jsonify
from db_handler import get_detection_history, get_uploaded_files, get_file_results, get_system_stats, get_detection_result_by_id, get_batch_history, get_batch_details
import traceback


def register_history_routes(app, analyzer_instance=None):
    """注册历史记录相关路由"""
    
    @app.route('/api/history', methods=['GET'])
    def api_history():
        """API: 获取检测历史（从数据库读取）"""
        try:
            days = request.args.get('days', type=int)
            recent_count = request.args.get('recent', type=int, default=1000)
            # 限制最大值为10000，防止过载
            recent_count = min(recent_count, 10000)
            
            recent_records, analysis = get_detection_history(days=days, limit=recent_count)
            
            return jsonify({
                'success': True,
                'analysis': analysis,
                'recent_records': recent_records
            })
        except Exception as e:
            print(f"历史记录查询错误: {e}")
            print(traceback.format_exc())
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500
    
    @app.route('/api/history/batches', methods=['GET'])
    def api_batch_history():
        """API: 获取批次分组的历史记录（新版历史页面）"""
        try:
            days = request.args.get('days', type=int)
            limit = request.args.get('limit', type=int, default=100)
            limit = min(limit, 1000)
            
            filters = {}
            if request.args.get('type'):
                filters['type'] = request.args.get('type')  # 'attack' or 'normal'
            if request.args.get('threat_min'):
                filters['threat_min'] = float(request.args.get('threat_min'))
            if request.args.get('confidence_min'):
                filters['confidence_min'] = float(request.args.get('confidence_min'))
            
            batches, analysis = get_batch_history(days=days, limit=limit, filters=filters if filters else None)
            
            return jsonify({
                'success': True,
                'batches': batches,
                'analysis': analysis
            })
        except Exception as e:
            print(f"批次历史查询错误: {e}")
            print(traceback.format_exc())
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500
    
    @app.route('/api/history/batch/<batch_id>', methods=['GET'])
    def api_batch_details(batch_id):
        """API: 获取指定批次的详细记录"""
        try:
            limit = request.args.get('limit', type=int, default=5000)
            records = get_batch_details(batch_id, limit=limit)
            
            if not records:
                return jsonify({
                    'success': False,
                    'error': '批次不存在或无记录'
                }), 404
            
            return jsonify({
                'success': True,
                'records': records,
                'count': len(records)
            })
        except Exception as e:
            print(f"获取批次详情失败: {e}")
            print(traceback.format_exc())
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500
    
    @app.route('/api/files', methods=['GET'])
    def api_get_files():
        """API: 获取上传文件列表"""
        try:
            files = get_uploaded_files(limit=50)
            return jsonify({
                'success': True,
                'files': files
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500
    
    @app.route('/api/files/<int:file_id>/results', methods=['GET'])
    def api_get_file_results(file_id):
        """API: 获取指定文件的检测结果"""
        try:
            results = get_file_results(file_id)
            return jsonify({
                'success': True,
                'results': results
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500
    
    @app.route('/api/history/<int:result_id>', methods=['GET'])
    def api_get_detection_detail(result_id):
        """API: 获取单条检测结果的详细信息"""
        try:
            result = get_detection_result_by_id(result_id)
            if not result:
                return jsonify({
                    'success': False,
                    'error': '记录不存在'
                }), 404
            
            return jsonify({
                'success': True,
                'result': result
            })
        except Exception as e:
            print(f"获取检测详情失败: {e}")
            print(traceback.format_exc())
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500
    
    @app.route('/api/status', methods=['GET'])
    def api_status():
        """API: 获取系统状态"""
        try:
            db_stats = get_system_stats()
            
            analyzer_ready = False
            analyzer_message = "未初始化"
            models_count = 0
            
            if analyzer_instance is not None:
                try:
                    if hasattr(analyzer_instance, 'predictor') and hasattr(analyzer_instance.predictor, 'models'):
                        models_count = len(analyzer_instance.predictor.models)
                        if models_count > 0:
                            analyzer_ready = True
                            analyzer_message = f"已加载 {models_count} 个模型"
                        else:
                            analyzer_message = "未找到训练好的模型"
                    else:
                        analyzer_message = "分析器结构异常"
                except Exception as e:
                    analyzer_message = f"分析器检查失败: {str(e)}"
            
            stats = {
                **db_stats,
                'analyzer_initialized': analyzer_ready,
                'analyzer_message': analyzer_message,
                'models_count': models_count,
                'history_count': db_stats.get('total_detections', 0)
            }
            
            return jsonify({
                'success': True,
                'status': stats
            })
        except Exception as e:
            print(f"获取系统状态失败: {e}")
            print(traceback.format_exc())
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500

