/**
 * CICFlowMeter-Compatible Network Feature Extractor - Node.js Wrapper
 * Full 84 features support with Active/Idle time tracking
 */

const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs').promises;
const csv = require('csv-parser');
const { createReadStream } = require('fs');

class CICFlowMeterExtractor {
    constructor(pythonScriptPath = './cicflowmeter_extractor.py') {
        this.pythonScriptPath = pythonScriptPath;
        this.pythonCommand = 'python3';
        this.flowTimeout = 120.0;  // seconds
        this.activeTimeout = 5.0;   // seconds
    }

    /**
     * تعيين Flow Timeout
     */
    setFlowTimeout(timeout) {
        this.flowTimeout = timeout;
    }

    /**
     * تعيين Active Timeout
     */
    setActiveTimeout(timeout) {
        this.activeTimeout = timeout;
    }

    /**
     * استخراج الفيتشرز من PCAP file
     * @param {string} pcapFilePath - مسار ملف PCAP
     * @param {string} outputCsvPath - مسار ملف CSV الناتج
     * @returns {Promise<Object>} - نتيجة العملية
     */
    async extractFeatures(pcapFilePath, outputCsvPath = null) {
        return new Promise((resolve, reject) => {
            if (!outputCsvPath) {
                outputCsvPath = pcapFilePath.replace('.pcap', '_cicflow_features.csv');
            }

            const args = [
                this.pythonScriptPath,
                pcapFilePath,
                '-o',
                outputCsvPath,
                '--flow-timeout',
                this.flowTimeout.toString(),
                '--active-timeout',
                this.activeTimeout.toString()
            ];

            const pythonProcess = spawn(this.pythonCommand, args);

            let stdout = '';
            let stderr = '';

            pythonProcess.stdout.on('data', (data) => {
                stdout += data.toString();
                console.log(`[CICFlowMeter] ${data.toString()}`);
            });

            pythonProcess.stderr.on('data', (data) => {
                stderr += data.toString();
                console.error(`[CICFlowMeter Error] ${data.toString()}`);
            });

            pythonProcess.on('close', async (code) => {
                if (code === 0) {
                    try {
                        const features = await this.readCsv(outputCsvPath);
                        const stats = this.calculateAdvancedStatistics(features);
                        
                        resolve({
                            success: true,
                            outputFile: outputCsvPath,
                            flowsCount: features.length,
                            featuresCount: Object.keys(features[0] || {}).length,
                            features: features,
                            statistics: stats,
                            stdout: stdout
                        });
                    } catch (error) {
                        reject({
                            success: false,
                            error: 'Failed to read CSV output',
                            details: error.message
                        });
                    }
                } else {
                    reject({
                        success: false,
                        error: 'Python script failed',
                        code: code,
                        stderr: stderr
                    });
                }
            });

            pythonProcess.on('error', (error) => {
                reject({
                    success: false,
                    error: 'Failed to start Python process',
                    details: error.message
                });
            });
        });
    }

    /**
     * قراءة CSV file
     */
    async readCsv(csvPath) {
        return new Promise((resolve, reject) => {
            const results = [];
            
            createReadStream(csvPath)
                .pipe(csv())
                .on('data', (data) => results.push(data))
                .on('end', () => resolve(results))
                .on('error', (error) => reject(error));
        });
    }

    /**
     * حساب إحصائيات متقدمة
     */
    calculateAdvancedStatistics(features) {
        if (!features || features.length === 0) {
            return null;
        }

        const stats = {
            totalFlows: features.length,
            protocols: {},
            ports: {},
            labels: {},
            flowStats: {},
            activeIdleStats: {},
            bulkTransferStats: {}
        };

        // Protocol distribution
        features.forEach(flow => {
            const protocol = flow['Protocol'];
            stats.protocols[protocol] = (stats.protocols[protocol] || 0) + 1;

            const port = flow['Dst Port'];
            stats.ports[port] = (stats.ports[port] || 0) + 1;

            const label = flow['Label'];
            stats.labels[label] = (stats.labels[label] || 0) + 1;
        });

        // Calculate averages for key metrics
        const metrics = [
            'Flow Duration',
            'Flow Byts/s',
            'Flow Pkts/s',
            'Tot Fwd Pkts',
            'Tot Bwd Pkts',
            'Active Mean',
            'Idle Mean',
            'Fwd Byts/b Avg',
            'Bwd Byts/b Avg'
        ];

        metrics.forEach(metric => {
            const values = features
                .map(f => parseFloat(f[metric]))
                .filter(v => !isNaN(v) && v > 0);
            
            if (values.length > 0) {
                stats.flowStats[metric] = {
                    mean: this.mean(values),
                    median: this.median(values),
                    min: Math.min(...values),
                    max: Math.max(...values),
                    std: this.std(values)
                };
            }
        });

        // Active/Idle statistics
        const activeValues = features
            .map(f => parseFloat(f['Active Mean']))
            .filter(v => !isNaN(v) && v > 0);
        
        const idleValues = features
            .map(f => parseFloat(f['Idle Mean']))
            .filter(v => !isNaN(v) && v > 0);

        stats.activeIdleStats = {
            flowsWithActiveTime: activeValues.length,
            flowsWithIdleTime: idleValues.length,
            avgActiveTime: activeValues.length > 0 ? this.mean(activeValues) : 0,
            avgIdleTime: idleValues.length > 0 ? this.mean(idleValues) : 0
        };

        // Bulk transfer statistics
        const fwdBulkFlows = features.filter(f => parseFloat(f['Fwd Byts/b Avg']) > 0);
        const bwdBulkFlows = features.filter(f => parseFloat(f['Bwd Byts/b Avg']) > 0);

        stats.bulkTransferStats = {
            fwdBulkFlows: fwdBulkFlows.length,
            bwdBulkFlows: bwdBulkFlows.length,
            totalBulkFlows: fwdBulkFlows.length + bwdBulkFlows.length
        };

        return stats;
    }

    /**
     * اكتشاف الهجمات باستخدام قواعد CICFlowMeter
     */
    detectAttacks(features) {
        const attacks = {
            ddos: [],
            portScan: [],
            bruteForce: [],
            slowloris: [],
            botnet: []
        };

        features.forEach((flow, index) => {
            // DDoS Detection
            const flowPktsPerSec = parseFloat(flow['Flow Pkts/s']);
            const synCount = parseInt(flow['SYN Flag Cnt']);
            const totFwdPkts = parseInt(flow['Tot Fwd Pkts']);
            
            if (flowPktsPerSec > 100 && synCount > 10) {
                attacks.ddos.push({
                    index,
                    dstPort: flow['Dst Port'],
                    pktsPerSec: flowPktsPerSec,
                    synCount: synCount,
                    severity: 'high'
                });
            }

            // Port Scan Detection
            const flowDuration = parseFloat(flow['Flow Duration']);
            const downUpRatio = parseFloat(flow['Down/Up Ratio']);
            
            if (totFwdPkts < 5 && flowDuration < 1000000 && synCount > 0) {
                attacks.portScan.push({
                    index,
                    dstPort: flow['Dst Port'],
                    synCount: synCount,
                    severity: 'medium'
                });
            }

            // Brute Force Detection
            const ackCount = parseInt(flow['ACK Flag Cnt']);
            const pshCount = parseInt(flow['PSH Flag Cnt']);
            
            if (totFwdPkts > 50 && ackCount > totFwdPkts * 0.7 && pshCount > 10) {
                attacks.bruteForce.push({
                    index,
                    dstPort: flow['Dst Port'],
                    fwdPkts: totFwdPkts,
                    severity: 'high'
                });
            }

            // Slowloris Detection
            const activeMean = parseFloat(flow['Active Mean']);
            const idleMean = parseFloat(flow['Idle Mean']);
            
            if (flowDuration > 10000000 && idleMean > activeMean * 2 && totFwdPkts < 20) {
                attacks.slowloris.push({
                    index,
                    dstPort: flow['Dst Port'],
                    duration: flowDuration,
                    severity: 'high'
                });
            }

            // Botnet Communication Detection
            const fwdBytesPerBulk = parseFloat(flow['Fwd Byts/b Avg']);
            const bwdBytesPerBulk = parseFloat(flow['Bwd Byts/b Avg']);
            
            if ((fwdBytesPerBulk > 0 || bwdBytesPerBulk > 0) && 
                flowDuration > 5000000 && 
                totFwdPkts > 20) {
                attacks.botnet.push({
                    index,
                    dstPort: flow['Dst Port'],
                    bulkTransfer: true,
                    severity: 'medium'
                });
            }
        });

        return attacks;
    }

    /**
     * مقارنة مع CICFlowMeter dataset
     */
    async compareWithCICDataset(extractedFeaturesPath, cicDatasetPath) {
        try {
            const extracted = await this.readCsv(extractedFeaturesPath);
            const dataset = await this.readCsv(cicDatasetPath);

            const comparison = {
                extractedFlows: extracted.length,
                datasetFlows: dataset.length,
                featureComparison: {}
            };

            // Compare feature statistics
            const features = Object.keys(extracted[0] || {});
            
            features.forEach(feature => {
                const extractedValues = extracted.map(f => parseFloat(f[feature])).filter(v => !isNaN(v));
                const datasetValues = dataset.map(f => parseFloat(f[feature])).filter(v => !isNaN(v));

                if (extractedValues.length > 0 && datasetValues.length > 0) {
                    comparison.featureComparison[feature] = {
                        extracted: {
                            mean: this.mean(extractedValues),
                            std: this.std(extractedValues)
                        },
                        dataset: {
                            mean: this.mean(datasetValues),
                            std: this.std(datasetValues)
                        },
                        similarity: this.calculateSimilarity(extractedValues, datasetValues)
                    };
                }
            });

            return comparison;
        } catch (error) {
            throw new Error(`Comparison failed: ${error.message}`);
        }
    }

    // Helper methods
    mean(arr) {
        return arr.reduce((a, b) => a + b, 0) / arr.length;
    }

    median(arr) {
        const sorted = arr.slice().sort((a, b) => a - b);
        const mid = Math.floor(sorted.length / 2);
        return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
    }

    std(arr) {
        const avg = this.mean(arr);
        const squareDiffs = arr.map(value => Math.pow(value - avg, 2));
        return Math.sqrt(this.mean(squareDiffs));
    }

    calculateSimilarity(arr1, arr2) {
        const mean1 = this.mean(arr1);
        const mean2 = this.mean(arr2);
        const std1 = this.std(arr1);
        const std2 = this.std(arr2);

        // Simple similarity metric (0-100%)
        const meanDiff = Math.abs(mean1 - mean2) / Math.max(mean1, mean2, 1);
        const stdDiff = Math.abs(std1 - std2) / Math.max(std1, std2, 1);
        
        return Math.max(0, 100 - (meanDiff + stdDiff) * 50);
    }

    async checkPythonAvailable() {
        return new Promise((resolve) => {
            const process = spawn(this.pythonCommand, ['--version']);
            process.on('close', (code) => resolve(code === 0));
            process.on('error', () => resolve(false));
        });
    }
}

module.exports = CICFlowMeterExtractor;
