#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
报告相关API路由
"""

from flask import request, jsonify, send_file
from pathlib import Path
from datetime import datetime


def register_report_routes(app, analyzer_instance):
    """注册报告相关路由"""
    
    analyzer = analyzer_instance
    
    @app.route('/api/report', methods=['POST'])
    def api_generate_report():
        """API: 生成检测报告"""
        try:
            if analyzer is None:
                return jsonify({'success': False, 'error': '检测分析器未初始化'}), 500
            
            data = request.get_json()
            if 'result' not in data:
                return jsonify({'success': False, 'error': '未提供检测结果'}), 400
            
            result = data['result']
            
            report_dir = Path('reports')
            report_dir.mkdir(exist_ok=True)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'detection_report_{timestamp}.txt'
            report_path = report_dir / filename
            
            report_text = analyzer.generate_report(result, str(report_path))
            
            return jsonify({
                'success': True,
                'report_path': filename,  # 只返回文件名，不包含目录
                'report_text': report_text
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500
    
    @app.route('/api/report/batch', methods=['POST'])
    def api_generate_batch_report():
        """API: 生成批量检测报告"""
        try:
            if analyzer is None:
                return jsonify({'success': False, 'error': '检测分析器未初始化'}), 500
            
            data = request.get_json()
            if 'batch_result' not in data:
                return jsonify({'success': False, 'error': '未提供批量检测结果'}), 400
            
            batch_result = data['batch_result']
            summary = batch_result.get('summary', {})
            
            report_dir = Path('reports')
            report_dir.mkdir(exist_ok=True)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f'batch_detection_report_{timestamp}.txt'
            report_path = report_dir / filename
            report_lines = []
            report_lines.append("=" * 80)
            report_lines.append(" " * 15 + "磐石之眼（FirmRock Vision）- 批量检测分析报告")
            report_lines.append("=" * 80)
            report_lines.append(f"\n生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
            report_lines.append("\n" + "-" * 80)
            

            report_lines.append("\n【批量检测摘要】")
            report_lines.append(f"  总样本数: {summary.get('total_samples', 0)}")
            report_lines.append(f"  正常流量: {summary.get('normal_count', 0)}")
            report_lines.append(f"  攻击流量: {summary.get('attack_count', 0)}")
            report_lines.append(f"  攻击率: {summary.get('attack_rate', 0):.2f}%")
            

            attack_distribution = summary.get('attack_distribution', {})
            if attack_distribution:
                report_lines.append("\n【攻击类型分布】")
                for attack_type, count in attack_distribution.items():
                    report_lines.append(f"  {attack_type}: {count} 个")
            

            threat_distribution = summary.get('threat_distribution', {})
            if threat_distribution:
                report_lines.append("\n【威胁等级分布】")
                for level, count in threat_distribution.items():
                    report_lines.append(f"  {level}: {count} 个")
            

            top_threats = summary.get('top_threats', [])
            if top_threats:
                report_lines.append("\n【高威胁样本 Top 5】")
                for idx, threat in enumerate(top_threats[:5], 1):
                    report_lines.append(f"\n  样本 #{idx}")
                    result = threat.get('result', {})
                    pred = result.get('prediction', {})
                    threat_analysis = result.get('threat_analysis', {})
                    
                    report_lines.append(f"    攻击类型: {pred.get('attack_type', 'N/A')}")
                    report_lines.append(f"    威胁得分: {threat_analysis.get('threat_score', 0)}/100")
                    report_lines.append(f"    威胁等级: {threat_analysis.get('threat_level', 'N/A')}")
                    report_lines.append(f"    置信度: {pred.get('confidence', 0)*100:.2f}%")
            

            report_lines.append("\n【安全建议】")
            attack_count = summary.get('attack_count', 0)
            if attack_count == 0:
                report_lines.append("  ✓ 未检测到异常流量，网络环境安全")
            elif attack_count < summary.get('total_samples', 1) * 0.1:
                report_lines.append("  ⚠ 检测到少量攻击流量，建议:")
                report_lines.append("    1. 对攻击来源IP进行重点监控")
                report_lines.append("    2. 检查防火墙规则配置")
                report_lines.append("    3. 定期审计系统日志")
            else:
                report_lines.append("  🚨 检测到大量攻击流量，建议立即:")
                report_lines.append("    1. 启动应急响应流程")
                report_lines.append("    2. 隔离可疑网段")
                report_lines.append("    3. 分析攻击路径和目标")
                report_lines.append("    4. 加强网络边界防护")
                report_lines.append("    5. 联系安全团队进行深入调查")
            
            report_lines.append("\n" + "=" * 80)
            report_text = "\n".join(report_lines)
            
            # 保存到文件
            with open(report_path, 'w', encoding='utf-8') as f:
                f.write(report_text)
            
            return jsonify({
                'success': True,
                'report_path': filename,  # 只返回文件名，不包含目录
                'report_text': report_text
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': str(e)
            }), 500
    
    @app.route('/api/download/report/<filename>')
    def api_download_report(filename):
        """API: 下载报告文件"""
        try:
            report_path = Path('reports') / filename
            if report_path.exists():
                return send_file(str(report_path), as_attachment=True)
            else:
                return jsonify({'success': False, 'error': '报告文件不存在'}), 404
        except Exception as e:
            return jsonify({'success': False, 'error': str(e)}), 500

