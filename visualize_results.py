#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
磐石之眼（FirmRock Vision）- 智能网络入侵检测与威胁分析系统 - 结果可视化模块
生成模型性能对比图表、混淆矩阵、ROC曲线等
"""

import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from pathlib import Path
import pickle
import warnings
from sklearn.metrics import roc_curve, confusion_matrix

warnings.filterwarnings('ignore')

# 设置中文字体
plt.rcParams['font.sans-serif'] = ['SimHei', 'DejaVu Sans', 'Arial Unicode MS']
plt.rcParams['axes.unicode_minus'] = False

# 设置图表样式
sns.set_style("whitegrid")
plt.rcParams['figure.figsize'] = (12, 8)


def load_results():
    """加载模型结果"""
    results_dir = Path('results')
    models_dir = Path('models')
    
    if not results_dir.exists() or not (results_dir / 'model_comparison.csv').exists():
        print("错误: 未找到模型结果，请先运行 train_models.py")
        return None, None
    
    results_df = pd.read_csv(results_dir / 'model_comparison.csv')
    
    # 加载模型预测结果
    models_data = {}
    for model_file in models_dir.glob('*_binary.pkl'):
        model_name = model_file.stem.replace('_binary', '')
        try:
            with open(model_file, 'rb') as f:
                models_data[model_name] = pickle.load(f)
        except:
            pass
    
    return results_df, models_data


def plot_model_comparison(results_df):
    """绘制模型性能对比图"""
    print("生成模型性能对比图...")
    
    # 过滤二分类模型
    binary_models = results_df[results_df['Model'].str.contains('binary', na=False)].copy()
    binary_models['Model'] = binary_models['Model'].str.replace('_binary', '')
    
    if len(binary_models) == 0:
        print("警告: 没有找到二分类模型结果")
        return
    
    fig, axes = plt.subplots(2, 2, figsize=(16, 12))
    fig.suptitle('模型性能对比 - 二分类（正常 vs 攻击）', fontsize=16, fontweight='bold')
    
    metrics = ['Accuracy', 'Precision', 'Recall', 'F1']
    
    for idx, metric in enumerate(metrics):
        ax = axes[idx // 2, idx % 2]
        
        bars = ax.bar(range(len(binary_models)), binary_models[metric], 
                     color=sns.color_palette("husl", len(binary_models)))
        ax.set_xticks(range(len(binary_models)))
        ax.set_xticklabels(binary_models['Model'], rotation=45, ha='right')
        ax.set_ylabel(metric)
        ax.set_title(f'{metric} 对比')
        ax.set_ylim([0, 1])
        ax.grid(axis='y', alpha=0.3)
        
        # 添加数值标签
        for i, (bar, val) in enumerate(zip(bars, binary_models[metric])):
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.01,
                   f'{val:.4f}', ha='center', va='bottom', fontsize=10)
    
    plt.tight_layout()
    output_path = Path('results') / '01_model_comparison.png'
    plt.savefig(output_path, dpi=300, bbox_inches='tight')
    print(f"  已保存: {output_path}")
    plt.close()


def plot_confusion_matrices():
    """绘制混淆矩阵"""
    print("生成混淆矩阵图...")
    
    models_dir = Path('models')
    data_dir = Path('processed_data')
    
    if not data_dir.exists():
        print("警告: 未找到测试数据")
        return
    
    # 加载测试数据
    y_test = pd.read_csv(data_dir / 'y_test.csv').values.ravel()
    
    # 找到所有二分类模型
    binary_models = list(models_dir.glob('*_binary.pkl'))
    
    if len(binary_models) == 0:
        print("警告: 没有找到二分类模型")
        return
    
    n_models = len(binary_models)
    cols = min(3, n_models)
    rows = (n_models + cols - 1) // cols
    
    fig, axes = plt.subplots(rows, cols, figsize=(6*cols, 5*rows))
    if n_models == 1:
        axes = [axes]
    else:
        axes = axes.flatten()
    
    fig.suptitle('混淆矩阵对比 - 二分类模型', fontsize=16, fontweight='bold')
    
    for idx, model_file in enumerate(binary_models):
        model_name = model_file.stem.replace('_binary', '')
        
        try:
            with open(model_file, 'rb') as f:
                model = pickle.load(f)
            
            X_test = pd.read_csv(data_dir / 'X_test.csv')
            y_pred = model.predict(X_test)
            
            cm = confusion_matrix(y_test, y_pred)
            
            ax = axes[idx] if n_models > 1 else axes[0]
            sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=ax,
                       xticklabels=['正常', '攻击'],
                       yticklabels=['正常', '攻击'])
            ax.set_title(f'{model_name}')
            ax.set_ylabel('实际')
            ax.set_xlabel('预测')
            
        except Exception as e:
            print(f"  警告: 无法加载模型 {model_name}: {e}")
            if n_models > 1:
                axes[idx].axis('off')
    
    # 隐藏多余的子图
    for idx in range(n_models, len(axes)):
        axes[idx].axis('off')
    
    plt.tight_layout()
    output_path = Path('results') / '02_confusion_matrices.png'
    plt.savefig(output_path, dpi=300, bbox_inches='tight')
    print(f"  已保存: {output_path}")
    plt.close()


def plot_roc_curves():
    """绘制ROC曲线"""
    print("生成ROC曲线图...")
    
    models_dir = Path('models')
    data_dir = Path('processed_data')
    
    if not data_dir.exists():
        print("警告: 未找到测试数据")
        return
    
    # 加载测试数据
    y_test = pd.read_csv(data_dir / 'y_test.csv').values.ravel()
    X_test = pd.read_csv(data_dir / 'X_test.csv')
    
    # 找到所有二分类模型
    binary_models = list(models_dir.glob('*_binary.pkl'))
    
    if len(binary_models) == 0:
        print("警告: 没有找到二分类模型")
        return
    
    plt.figure(figsize=(10, 8))
    
    for model_file in binary_models:
        model_name = model_file.stem.replace('_binary', '')
        
        try:
            with open(model_file, 'rb') as f:
                model = pickle.load(f)
            
            if hasattr(model, 'predict_proba'):
                y_pred_proba = model.predict_proba(X_test)[:, 1]
                fpr, tpr, _ = roc_curve(y_test, y_pred_proba)
                
                from sklearn.metrics import roc_auc_score
                auc = roc_auc_score(y_test, y_pred_proba)
                
                plt.plot(fpr, tpr, label=f'{model_name} (AUC = {auc:.4f})', linewidth=2)
        except Exception as e:
            print(f"  警告: 无法绘制 {model_name} 的ROC曲线: {e}")
    
    plt.plot([0, 1], [0, 1], 'k--', label='随机猜测 (AUC = 0.5000)')
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel('假阳性率 (False Positive Rate)', fontsize=12)
    plt.ylabel('真阳性率 (True Positive Rate)', fontsize=12)
    plt.title('ROC曲线对比 - 二分类模型', fontsize=14, fontweight='bold')
    plt.legend(loc="lower right", fontsize=10)
    plt.grid(alpha=0.3)
    
    output_path = Path('results') / '03_roc_curves.png'
    plt.savefig(output_path, dpi=300, bbox_inches='tight')
    print(f"  已保存: {output_path}")
    plt.close()


def plot_training_time_comparison(results_df):
    """绘制训练时间对比"""
    print("生成训练时间对比图...")
    
    binary_models = results_df[results_df['Model'].str.contains('binary', na=False)].copy()
    binary_models['Model'] = binary_models['Model'].str.replace('_binary', '')
    
    if len(binary_models) == 0:
        return
    
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    
    # 训练时间
    axes[0].bar(range(len(binary_models)), binary_models['Train_Time'], 
               color=sns.color_palette("husl", len(binary_models)))
    axes[0].set_xticks(range(len(binary_models)))
    axes[0].set_xticklabels(binary_models['Model'], rotation=45, ha='right')
    axes[0].set_ylabel('时间 (秒)')
    axes[0].set_title('训练时间对比')
    axes[0].grid(axis='y', alpha=0.3)
    
    # 预测时间
    axes[1].bar(range(len(binary_models)), binary_models['Predict_Time'], 
               color=sns.color_palette("husl", len(binary_models)))
    axes[1].set_xticks(range(len(binary_models)))
    axes[1].set_xticklabels(binary_models['Model'], rotation=45, ha='right')
    axes[1].set_ylabel('时间 (秒)')
    axes[1].set_title('预测时间对比')
    axes[1].grid(axis='y', alpha=0.3)
    
    plt.tight_layout()
    output_path = Path('results') / '04_training_time.png'
    plt.savefig(output_path, dpi=300, bbox_inches='tight')
    print(f"  已保存: {output_path}")
    plt.close()


def plot_attack_type_distribution():
    """绘制攻击类型分布"""
    print("生成攻击类型分布图...")
    
    data_dir = Path('processed_data')
    
    if not (data_dir / 'attack_cat_test.csv').exists():
        print("警告: 未找到攻击类型数据")
        return
    
    attack_cats = pd.read_csv(data_dir / 'attack_cat_test.csv')
    attack_cats.columns = ['attack_cat']
    
    # 统计攻击类型分布
    attack_dist = attack_cats['attack_cat'].value_counts()
    
    plt.figure(figsize=(12, 6))
    bars = plt.bar(range(len(attack_dist)), attack_dist.values, 
                   color=sns.color_palette("husl", len(attack_dist)))
    plt.xticks(range(len(attack_dist)), attack_dist.index, rotation=45, ha='right')
    plt.ylabel('样本数', fontsize=12)
    plt.xlabel('攻击类型', fontsize=12)
    plt.title('测试集攻击类型分布', fontsize=14, fontweight='bold')
    plt.grid(axis='y', alpha=0.3)
    
    # 添加数值标签
    for bar, val in zip(bars, attack_dist.values):
        plt.text(bar.get_x() + bar.get_width()/2, bar.get_height() + max(attack_dist.values)*0.01,
                f'{val:,}', ha='center', va='bottom', fontsize=9)
    
    plt.tight_layout()
    output_path = Path('results') / '05_attack_type_distribution.png'
    plt.savefig(output_path, dpi=300, bbox_inches='tight')
    print(f"  已保存: {output_path}")
    plt.close()


def main():
    """主函数"""
    print("\n" + "="*80)
    print(" " * 15 + "磐石之眼（FirmRock Vision）- 结果可视化")
    print("="*80)
    
    # 创建结果目录
    results_dir = Path('results')
    results_dir.mkdir(exist_ok=True)
    
    # 加载结果
    results_df, models_data = load_results()
    
    if results_df is None:
        return
    
    # 生成各种图表
    plot_model_comparison(results_df)
    plot_confusion_matrices()
    plot_roc_curves()
    plot_training_time_comparison(results_df)
    plot_attack_type_distribution()
    
    print("\n" + "="*80)
    print("可视化完成!")
    print("="*80)
    print(f"\n所有图表已保存到: {results_dir.absolute()}")


if __name__ == "__main__":
    main()

