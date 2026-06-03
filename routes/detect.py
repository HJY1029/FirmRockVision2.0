#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
检测相关API路由 (重构版 - 支持异步任务)
"""

from flask import request, jsonify
from file_processor import read_csv_file, extract_features, validate_features, detect_file_encoding, preview_csv_info, read_csv_chunk
from db_handler import save_uploaded_file, update_file_status, save_batch_detection_results, save_detection_result
import traceback
import os
import uuid
import time
import pandas as pd
from pathlib import Path


def run_batch_detection_task(task_id, task_manager, file_path, file_id, settings, analyzer):
    """
    后台执行的批量检测任务
    """
    try:
        task_manager.update_progress(task_id, 5, "正在读取文件...")
        
        start_row = settings.get('start_row', 0)
        num_rows = settings.get('num_rows', 1000)
        read_mode = settings.get('read_mode', 'sequential')
        
        try:
            with open(file_path, 'rb') as f:
                content_preview = f.read(1024 * 1024)
                detected_encoding = detect_file_encoding(content_preview)
            
            # 智能探测文件格式（是否有Header）
            # 磐石之眼特有逻辑：49列通常是无Header的UNSW原始数据
            from file_processor import UNSW_COLUMN_NAMES
            
            probe_df = pd.read_csv(file_path, encoding=detected_encoding, nrows=1, header=None)
            is_unsw_no_header = False
            
            if len(probe_df.columns) == 49:
                first_row_values = probe_df.iloc[0].astype(str).tolist()
                if 'sttl' not in first_row_values and 'sbytes' not in first_row_values:
                    is_unsw_no_header = True
            
            task_manager.update_progress(task_id, 10, "正在加载数据块...")
            
            read_kwargs = {
                'encoding': detected_encoding,
                'nrows': num_rows
            }
            
            if is_unsw_no_header:
                # 无Header模式：指定列名，不需要header=0
                read_kwargs['header'] = None
                read_kwargs['names'] = UNSW_COLUMN_NAMES
                if start_row > 0:
                    read_kwargs['skiprows'] = start_row
            else:
                read_kwargs['header'] = 0
                if start_row > 0:
                    read_kwargs['skiprows'] = range(1, start_row + 1)
            
            df = pd.read_csv(file_path, **read_kwargs)
            
            if not is_unsw_no_header and start_row > 0:
                header_df = pd.read_csv(file_path, encoding=detected_encoding, nrows=0, header=0)
                df.columns = header_df.columns
                
        except Exception as e:
            raise ValueError(f"读取文件失败: {str(e)}")
            
        if not task_manager.update_progress(task_id, 20, "正在提取特征..."):
            return {'status': 'cancelled', 'message': '任务已停止'}
            
        df, extract_error = extract_features(df)
        if extract_error:
            raise ValueError(extract_error)
            
        validation_error = validate_features(df)
        if validation_error:
            raise ValueError(validation_error)
            
        total_rows = len(df)
        processed_rows = 0
        batch_size = 100
        all_results = []
        
        task_manager.update_progress(task_id, 30, f"开始分析 {total_rows} 条记录...")
        
        for i in range(0, total_rows, batch_size):
            if not task_manager.update_progress(task_id, 30 + int(60 * i / total_rows), f"正在分析: {i}/{total_rows}"):
                if all_results:
                     save_batch_detection_results(file_id, all_results, batch_id=task_id, batch_status='cancelled')
                return {
                    'status': 'cancelled', 
                    'message': '任务已停止', 
                    'partial_results': True,
                    'processed_rows': len(all_results)
                }
                
            batch_df = df.iloc[i:i+batch_size]
            batch_result = analyzer.detect_and_analyze(batch_df, save_history=False)
            
            if 'batch_results' in batch_result:
                all_results.extend(batch_result['batch_results'])
            
            processed_rows += len(batch_df)
            
        task_manager.update_progress(task_id, 90, "正在保存结果...")
        saved_count = save_batch_detection_results(file_id, all_results, batch_id=task_id, batch_status='completed')
        update_file_status(file_id, 'completed')
        
        summary = analyzer._generate_batch_summary(all_results)
        

        return {
            'batch_results': all_results, # 注意：如果结果太多，这里返回给前端可能会卡，通常只返回摘要，结果分页获取
            'summary': summary,
            'file_id': file_id,
            'processed_rows': processed_rows,
            'total_rows': total_rows
        }

    except Exception as e:
        update_file_status(file_id, 'failed')
        raise e


def register_detect_routes(app, analyzer_instance, task_manager_instance):
    """注册检测相关路由"""
    
    analyzer = analyzer_instance
    task_manager = task_manager_instance
    
    @app.route('/api/detect', methods=['POST'])
    def api_detect():
        """API: 单样本检测"""
        try:
            if analyzer is None:
                return jsonify({'success': False, 'error': '检测分析器未初始化'}), 500
            
            data = request.get_json()
            if not data:
                return jsonify({'success': False, 'error': '未提供数据'}), 400
            
            # 检测和分析
            result = analyzer.detect_and_analyze(data, save_history=True)
            
            # 保存到数据库（单次检测不设置batch_id）
            save_detection_result(None, 0, result, batch_id=None, batch_status='completed')
            
            return jsonify({
                'success': True,
                'result': result
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e),
                'traceback': traceback.format_exc()
            }), 500
    
    @app.route('/api/file/preview', methods=['POST'])
    def api_file_preview():
        """API: 文件预览（不读取全部内容）"""
        try:
            if not request.files:
                return jsonify({'success': False, 'error': '未上传文件'}), 400
            
            file = request.files['file']
            if not file or file.filename == '':
                return jsonify({'success': False, 'error': '未选择文件'}), 400
                
            # 保存临时文件
            upload_dir = Path(app.config['UPLOAD_FOLDER'])
            temp_filename = f"temp_preview_{uuid.uuid4()}_{file.filename}"
            temp_path = upload_dir / temp_filename
            file.save(temp_path)
            
            try:
                # 获取文件信息
                info = preview_csv_info(str(temp_path))
                
                # 并不立即删除，因为用户可能马上要确认处理
                # 但为了简单，我们这里要求用户确认后再重新上传（或者使用session/token关联临时文件）
                # 考虑到大文件上传耗时，最佳实践是保留文件，返回一个临时ID
                
                return jsonify({
                    'success': True,
                    'info': info,
                    'temp_file_id': temp_filename
                })
            except Exception as e:
                # 出错时清理文件
                if temp_path.exists():
                    os.remove(temp_path)
                raise e
                
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500

    @app.route('/api/detect/batch/start', methods=['POST'])
    def api_detect_batch_start():
        """API: 启动批量检测任务"""
        try:
            data = request.get_json()
            if not data:
                return jsonify({'success': False, 'error': '未提供参数'}), 400
                
            temp_file_id = data.get('temp_file_id')
            settings = data.get('settings', {})
            
            if not temp_file_id:
                return jsonify({'success': False, 'error': '未提供文件ID'}), 400
                
            file_path = Path(app.config['UPLOAD_FOLDER']) / temp_file_id
            if not file_path.exists():
                return jsonify({'success': False, 'error': '文件已过期或不存在，请重新上传'}), 404
                
            # 重命名为正式文件
            final_filename = temp_file_id.replace('temp_preview_', 'batch_')
            final_path = Path(app.config['UPLOAD_FOLDER']) / final_filename
            os.rename(file_path, final_path)
            
            # 记录到数据库
            file_info = preview_csv_info(str(final_path)) # 重新获取精确行数（如果有必要）
            file_id = save_uploaded_file(final_filename, file_info['file_size'], file_info['total_rows'], 'pending')
            
            # 提交任务
            task_id = task_manager.submit_task(
                run_batch_detection_task,
                str(final_path),
                file_id,
                settings,
                analyzer
            )
            
            return jsonify({
                'success': True,
                'task_id': task_id,
                'file_id': file_id,
                'message': '任务已启动'
            })
            
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500

    @app.route('/api/task/status/<task_id>', methods=['GET'])
    def api_task_status(task_id):
        """API: 获取任务状态"""
        status = task_manager.get_task_status(task_id)
        if not status:
            return jsonify({'success': False, 'error': '任务不存在'}), 404
            
        return jsonify({
            'success': True,
            'status': status
        })

    @app.route('/api/task/cancel/<task_id>', methods=['POST'])
    def api_task_cancel(task_id):
        """API: 取消任务"""
        success = task_manager.cancel_task(task_id)
        if not success:
             return jsonify({'success': False, 'error': '无法取消任务（可能已完成或不存在）'}), 400
             
        return jsonify({
            'success': True,
            'message': '已发送停止请求'
        })
    
    @app.route('/api/tasks/active', methods=['GET'])
    def api_get_active_tasks():
        """API: 获取所有活动任务"""
        try:
            active_tasks = task_manager.get_active_tasks()
            return jsonify({
                'success': True,
                'tasks': active_tasks
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500
