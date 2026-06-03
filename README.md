# 磐石之眼（FirmRock Vision）- 智能网络入侵检测与威胁分析系统

基于机器学习的智能网络安全威胁检测与分析平台，使用UNSW-NB15数据集进行网络流量异常检测、攻击类型识别和深度威胁分析。

## 项目概述

本项目实现了一个完整的智能网络入侵检测与威胁分析系统，具备以下核心功能：

## 核心功能

### 1. 智能检测功能
- **二分类检测**：快速识别网络流量是正常还是攻击
- **多分类识别**：对攻击流量进行细分类（9种攻击类型）
- **威胁评分**：基于多维度特征计算综合威胁得分（0-100分）
- **置信度评估**：提供模型预测的置信度，辅助决策

### 2. 深度分析功能
- **威胁特征分析**：识别异常网络特征，定位攻击行为
- **风险指标识别**：自动检测高风险网络行为模式
- **攻击类型识别**：精确识别9种攻击类型（Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Reconnaissance, Shellcode, Worms）
- **特征重要性分析**：基于30个关键特征进行深度分析

### 3. 报告与统计功能
- **详细检测报告**：自动生成包含威胁分析、处理建议的完整报告
- **批量检测分析**：支持批量数据检测和统计分析
- **历史记录管理**：保存检测历史，支持历史数据分析
- **趋势分析**：分析攻击类型分布和威胁等级趋势

### 4. 模型与性能
- **多模型支持**：Random Forest, XGBoost, LightGBM
- **模型对比**：对比多种机器学习算法的性能
- **可视化分析**：生成详细的性能评估图表

## 项目结构

```
UNSW_NB15/
├── app.py               # Web应用入口
├── main.py              # 主程序入口
├── data_preprocessing.py # 数据预处理模块
├── train_models.py      # 模型训练模块
├── visualize_results.py # 结果可视化模块
├── predict.py           # 预测模块
├── detection_analyzer.py # 检测分析模块
├── file_processor.py    # 文件处理模块
├── db_handler.py        # 数据库操作模块
├── requirements.txt     # 项目依赖
├── README.md            # 特征选择说明
├── README_PROJECT.md    # 项目说明（本文件）
├── 用户使用手册.md      # 用户使用指南
├── 数据文件说明.md      # 数据文件说明
├── 数据库说明.md        # 数据库说明
├── 云端部署指南.md      # 云端部署指南
│
├── processed_data/      # 预处理后的数据（运行后生成）
│   ├── X_train.csv
│   ├── y_train.csv
│   ├── X_test.csv
│   ├── y_test.csv
│   ├── attack_cat_train.csv
│   ├── attack_cat_test.csv
│   └── preprocessor.pkl
│
├── models/              # 预训练模型目录
│   ├── RandomForest_binary.pkl
│   ├── XGBoost_binary.pkl
│   ├── LightGBM_binary.pkl
│   └── ...
│
├── results/             # 评估结果和图表（运行后生成）
│   ├── model_comparison.csv
│   ├── 01_model_comparison.png
│   ├── 02_confusion_matrices.png
│   ├── 03_roc_curves.png
│   ├── 04_training_time.png
│   └── 05_attack_type_distribution.png
│
├── reports/             # 报告输出目录
│   └── detection_report_*.txt
│
├── static/              # 静态资源目录
├── templates/           # HTML模板目录
├── routes/              # Web路由目录
│   ├── detect.py        # 检测路由
│   ├── history.py       # 历史记录路由
│   └── report.py        # 报告路由
│
└── feature_selection_results/     # 特征选择结果（已有）
    ├── 04_selected_features.txt
    └── ...
```

### 核心模块说明

- **app.py**: Flask Web应用入口，提供页面路由和初始化配置
- **main.py**: 命令行主程序，支持数据预处理、模型训练、预测和分析
- **data_preprocessing.py**: 数据预处理模块，处理原始数据格式和特征选择
- **train_models.py**: 模型训练模块，实现多分类器集成训练（Random Forest/XGBoost/LightGBM）
- **visualize_results.py**: 结果可视化模块，生成模型评估图表
- **predict.py**: 预测模块，实现单样本和批量预测功能
- **detection_analyzer.py**: 检测分析模块，提供威胁评分和特征分析
- **file_processor.py**: 文件处理模块，支持CSV文件读取和解析
- **db_handler.py**: 数据库操作模块，管理SQLite数据库
- **routes/**: Web路由目录，包含检测、历史记录和报告的API路由
  - **detect.py**: 检测相关API路由（单样本检测、批量检测）
  - **history.py**: 历史记录API路由
  - **report.py**: 报告生成API路由

## 环境要求

- Python 3.8+
- scikit-learn
- pandas
- numpy
- matplotlib
- xgboost
- lightgbm
- flask
- sqlite3
- 推荐内存: 8GB+
- 磁盘空间: 至少2GB（用于数据集和模型）

## 安装依赖

```bash
pip install -r requirements.txt
```

```shell
pip install xgboost -i https://pypi.tuna.tsinghua.edu.cn/simple --trusted-host pypi.tuna.tsinghua.edu.cn
```



### 依赖说明

- **必需依赖**：
  - `pandas`: 数据处理
  - `numpy`: 数值计算
  - `scikit-learn`: 机器学习算法和工具
  - `matplotlib`: 基础绘图
  - `seaborn`: 高级可视化
  - `flask`: Web应用框架
  - `sqlite3`: 数据库支持

- **可选依赖**（提升性能）：
  - `xgboost`: XGBoost算法（推荐）
  - `lightgbm`: LightGBM算法（推荐）

## 快速开始

### 方式1：启动Web平台（推荐，面向大众）

```bash
# 1. 确保已安装依赖
pip install -r requirements.txt

# 2. 确保模型已训练（如果还没有）
python main.py --step train

# 3. 启动Web服务器
python app.py
```

然后在浏览器中访问：`http://localhost:5000`

Web平台提供：
- 友好的图形界面（蓝绿色动态渐变设计）
- 单样本和批量检测功能
- 实时威胁分析和报告生成
- 检测历史查看和统计分析

详细使用说明请查看：[用户使用手册.md](用户使用手册.md)

### 方式2：运行完整流程（命令行）

```bash
python main.py
```

这将自动执行：
1. 数据预处理
2. 模型训练
3. 结果可视化
4. 预测示例
5. 智能检测与分析

### 方式3：命令行批量检测

```bash
python main.py --mode batch --input data/test.csv --output results/analysis.txt
```

### 方式4：分步执行模式

```bash
# 数据预处理
python main.py --mode preprocess --input data/raw.csv --output processed_data/

# 模型训练
python main.py --mode train --input processed_data/ --output models/

# 结果可视化
python main.py --mode visualize --input models/ --output results/

# 预测
python main.py --mode predict --input data/test.csv --output results/predictions.csv

# 检测分析
python main.py --mode analyze --input data/test.csv --output results/analysis.txt
```

### 方式5：跳过已有步骤

如果已经完成某些步骤，可以跳过：

```bash
# 跳过预处理，直接训练
python main.py --skip-preprocess

# 跳过训练，直接可视化
python main.py --skip-train
```

## 使用检测与分析功能

### 方式1：使用检测分析器（推荐）

检测分析器提供了完整的检测、分析和报告生成功能：

```python
from detection_analyzer import DetectionAnalyzer

# 创建检测分析器
analyzer = DetectionAnalyzer()

# 单样本检测和分析
sample = {
    'sttl': 254,
    'sbytes': 496,
    'ct_state_ttl': 2,
    # ... 其他30个特征
}

result = analyzer.detect_and_analyze(sample)

# 查看结果
print(f"检测类型: {result['prediction']['type']}")
print(f"威胁得分: {result['threat_analysis']['threat_score']}/100")
print(f"威胁等级: {result['threat_analysis']['threat_level']}")

# 生成详细报告
analyzer.generate_report(result, 'reports/detection_report.txt')

# 批量检测
import pandas as pd
df = pd.read_csv('your_data.csv')
batch_result = analyzer.detect_and_analyze(df)
print(batch_result['summary'])

# 查看历史分析
history = analyzer.analyze_history(days=7)
print(history)
```

### 方式2：使用基础预测接口

```python
from predict import IDSPredictor

# 创建预测器
predictor = IDSPredictor()

# 准备数据（字典格式，包含30个特征）
sample = {
    'sttl': 254,
    'sbytes': 496,
    'ct_state_ttl': 2,
    'sload': 180363632,
    'smean': 248,
    'dttl': 0,
    'dbytes': 0,
    'dmean': 0,
    'dur': 0.000011,
    'dload': 0,
    'dinpkt': 0,
    'dpkts': 0,
    'state': 0,  # 需要编码后的值
    'sinpkt': 0.011,
    'ct_dst_sport_ltm': 1,
    'spkts': 2,
    'ct_src_dport_ltm': 1,
    'swin': 0,
    'dwin': 0,
    'ct_dst_src_ltm': 2,
    'djit': 0,
    'sjit': 0,
    'ct_dst_ltm': 1,
    'dloss': 0,
    'ct_srv_dst': 2,
    'ct_src_ltm': 1,
    'sloss': 0,
    'ct_srv_src': 2,
    'proto': 0,  # 需要编码后的值
    'dtcpb': 0
}

# 预测
result = predictor.predict(sample)

# 查看结果
print(f"预测结果: {result['prediction']}")
print(f"置信度: {result['confidence']:.4f}")

if 'attack_type' in result:
    print(f"攻击类型: {result['attack_type']}")
```

### 批量预测

```python
import pandas as pd
from predict import IDSPredictor

predictor = IDSPredictor()

# 从CSV文件加载数据
df = pd.read_csv('your_data.csv')

# 批量预测
results = predictor.predict(df)

# 查看结果
for i, result in enumerate(results):
    print(f"样本 {i+1}: {result['prediction']}")
```

## API接口说明

### 单样本检测接口
- **URL**: `/api/detect`
- **方法**: POST
- **参数**: JSON格式的网络流量特征
- **返回**: 检测结果和威胁分析

### 批量检测接口
- **URL**: `/api/detect/batch/start`
- **方法**: POST
- **参数**: 上传的CSV文件和检测设置
- **返回**: 任务ID和文件ID

### 任务状态接口
- **URL**: `/api/task/status/<task_id>`
- **方法**: GET
- **参数**: 任务ID
- **返回**: 任务状态和进度

### 历史记录接口
- **URL**: `/api/history`
- **方法**: GET
- **参数**: 可选的时间范围和限制
- **返回**: 检测历史记录

### 报告生成接口
- **URL**: `/api/report`
- **方法**: POST
- **参数**: 检测结果数据
- **返回**: 报告内容和文件路径

## 数据库说明

系统使用SQLite数据库存储检测记录和文件信息，数据库文件为`detection.db`。

主要表结构：
- **uploaded_files**: 存储上传文件信息
- **detection_results**: 存储检测结果

更多详细信息请参考`数据库说明.md`文件

## 模型说明

### 支持的算法

1. **Random Forest（随机森林）**
   - 默认使用，无需额外依赖
   - 稳定可靠，适合作为基准模型

2. **XGBoost**（可选）
   - 需要安装：`pip install xgboost`
   - 通常性能最佳，训练速度较快

3. **LightGBM**（可选）
   - 需要安装：`pip install lightgbm`
   - 训练速度最快，内存占用小

### 模型任务

1. **二分类任务**（正常 vs 攻击）
   - 模型文件：`*_binary.pkl`
   - 输出：正常/攻击 + 置信度

2. **多分类任务**（攻击类型识别）
   - 模型文件：`*_Multi.pkl`
   - 输出：9种攻击类型之一
   - 攻击类型：Analysis, Backdoor, DoS, Exploit, Fuzzers, Generic, Reconnaissance, Shellcode, Worms

## 特征说明

项目使用经过特征选择后的30个重要特征：

**Top 10 特征**（按重要性排序）：
1. `sttl` - 源端TTL值
2. `sbytes` - 源端字节数
3. `ct_state_ttl` - 状态-TTL统计
4. `sload` - 源端负载
5. `smean` - 源端平均包大小
6. `dttl` - 目标端TTL值
7. `dbytes` - 目标端字节数
8. `dmean` - 目标端平均包大小
9. `dur` - 连接持续时间
10. `dload` - 目标端负载

完整特征列表见：`feature_selection_results/04_selected_features.txt`

## 评估指标

模型评估使用以下指标：

- **准确率 (Accuracy)**: 正确预测的比例
- **精确率 (Precision)**: 预测为攻击中真正是攻击的比例
- **召回率 (Recall)**: 所有攻击中被正确识别的比例
- **F1分数**: 精确率和召回率的调和平均
- **ROC AUC**: ROC曲线下面积（仅二分类）

## 结果文件说明

### 模型对比表 (`results/model_comparison.csv`)

包含所有模型的性能指标对比。

### 可视化图表

1. **01_model_comparison.png**: 模型性能对比（准确率、精确率、召回率、F1）
2. **02_confusion_matrices.png**: 混淆矩阵对比
3. **03_roc_curves.png**: ROC曲线对比
4. **04_training_time.png**: 训练和预测时间对比
5. **05_attack_type_distribution.png**: 攻击类型分布

## 数据集信息

**UNSW-NB15数据集**：
- 总记录数: 2,540,047 条
- 训练集: 175,341 条
- 测试集: 82,332 条
- 原始特征: 49 个
- 使用特征: 30 个（经过特征选择）
- 标签: Normal (0) / Attack (1)
- 攻击类型: 9 种

## 性能预期

基于测试，典型性能指标：

| 模型 | 准确率 | 精确率 | 召回率 | F1分数 |
|------|--------|--------|--------|--------|
| Random Forest | ~0.90 | ~0.90 | ~0.90 | ~0.90 |
| XGBoost | ~0.92 | ~0.92 | ~0.92 | ~0.92 |
| LightGBM | ~0.91 | ~0.91 | ~0.91 | ~0.91 |

*注：实际性能可能因数据分布和参数设置而有所不同*

## 常见问题

### Q1: 内存不足怎么办？

**A**: 可以在 `data_preprocessing.py` 中对数据进行采样：

```python
# 在 load_datasets 函数中添加采样
train_df = train_df.sample(frac=0.5, random_state=42)  # 使用50%数据
```

### Q2: 训练时间太长？

**A**: 
1. 减少模型参数（如 `n_estimators`）
2. 使用数据采样
3. 只训练一个模型（如Random Forest）

### Q3: 如何添加新模型？

**A**: 在 `train_models.py` 的 `train_binary_classification` 方法中添加：

```python
models_config['YourModel'] = YourClassifier(...)
```

### Q4: 预测结果不准确？

**A**: 
1. 确保输入数据包含所有30个特征
2. 检查特征值是否在合理范围内
3. 确保使用正确的预处理器

## 检测与分析功能详解

### 威胁评分系统

系统采用多维度威胁评分机制（0-100分），综合考虑：
- **基础威胁得分**：基于攻击类型的威胁等级（0-50分）
- **特征异常得分**：基于异常网络特征的检测（0-30分）
- **风险指标得分**：基于高风险行为模式的识别（0-20分）

威胁等级划分：
- **严重** (81-100分)：严重威胁，系统可能已被入侵
- **高** (61-80分)：高危威胁，需立即处理
- **中** (41-60分)：潜在威胁，需进一步分析
- **低** (21-40分)：可疑流量，需关注
- **正常** (0-20分)：正常网络流量

### 检测报告内容

生成的检测报告包含：
1. **检测结果**：类型、置信度、攻击类型
2. **威胁分析**：威胁得分、威胁等级、异常特征、风险指标
3. **攻击描述**：详细的攻击类型说明
4. **处理建议**：针对性的安全建议

### 历史分析功能

支持对检测历史进行统计分析：
- 攻击率统计
- 攻击类型分布
- 威胁等级分布
- 威胁得分统计（均值、最大值、最小值、标准差）

## 扩展建议

1. **特征工程**：
   - 尝试不同的特征组合
   - 添加交互特征
   - 使用深度学习进行特征提取

2. **模型优化**：
   - 超参数调优（GridSearch/RandomSearch）
   - 集成学习（Stacking/Voting）
   - 深度学习模型（LSTM/CNN）

3. **实时检测**：
   - 部署为Web服务（Flask/FastAPI）
   - 流式数据处理
   - 在线学习

4. **增强分析功能**：
   - 攻击路径分析
   - 攻击时间序列分析
   - 攻击关联分析
   - 自动化响应机制

## 参考资源

- [UNSW-NB15数据集官网](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
- [scikit-learn文档](https://scikit-learn.org/)
- [XGBoost文档](https://xgboost.readthedocs.io/)
- [LightGBM文档](https://lightgbm.readthedocs.io/)

## 许可证

本项目仅用于学习和研究目的。

## 贡献

欢迎提交Issue和Pull Request！

---

**注意**: 本项目基于已有的特征选择结果。如果需要进行特征选择，请先运行 `feature_selection_statistical.py`。

