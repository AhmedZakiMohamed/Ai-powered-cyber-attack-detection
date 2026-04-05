const NetworkAttack = require("../models/networkAttackModel");
const catchAsync = require("../utils/catchAsync");
const AppError = require("../utils/AppError");
const { spawn } = require("child_process");
const path = require("path");
const fs = require("fs");
const Email = require("../utils/email");
const User = require("../models/userModel");
const config = require("../config");

// ======================== FEATURE MAPPING ========================
const FEATURE_MAPPING = {
  "Flow Duration": "flowDuration",
  "Tot Fwd Pkts": "totFwdPkts",
  "Tot Bwd Pkts": "totBwdPkts",
  "TotLen Fwd Pkts": "totlenFwdPkts",
  "TotLen Bwd Pkts": "totlenBwdPkts",
  "Fwd Pkt Len Max": "fwdPktLenMax",
  "Fwd Pkt Len Min": "fwdPktLenMin",
  "Fwd Pkt Len Mean": "fwdPktLenMean",
  "Fwd Pkt Len Std": "fwdPktLenStd",
  "Bwd Pkt Len Max": "bwdPktLenMax",
  "Bwd Pkt Len Min": "bwdPktLenMin",
  "Bwd Pkt Len Mean": "bwdPktLenMean",
  "Bwd Pkt Len Std": "bwdPktLenStd",
  "Flow IAT Mean": "flowIatMean",
  "Flow IAT Std": "flowIatStd",
  "Flow IAT Max": "flowIatMax",
  "Flow IAT Min": "flowIatMin",
  "Fwd IAT Tot": "fwdIatTot",
  "Fwd IAT Mean": "fwdIatMean",
  "Fwd IAT Std": "fwdIatStd",
  "Fwd IAT Max": "fwdIatMax",
  "Fwd IAT Min": "fwdIatMin",
  "Bwd IAT Tot": "bwdIatTot",
  "Bwd IAT Mean": "bwdIatMean",
  "Bwd IAT Std": "bwdIatStd",
  "Bwd IAT Max": "bwdIatMax",
  "Bwd IAT Min": "bwdIatMin",
  "Fwd PSH Flags": "fwdPshFlags",
  "Bwd PSH Flags": "bwdPshFlags",
  "Fwd URG Flags": "fwdUrgFlags",
  "Bwd URG Flags": "bwdUrgFlags",
  "Fwd Header Len": "fwdHeaderLen",
  "Bwd Header Len": "bwdHeaderLen",
  "Fwd Pkts/s": "fwdPktss",
  "Bwd Pkts/s": "bwdPktss",
  "Pkt Len Min": "pktLenMin",
  "Pkt Len Max": "pktLenMax",
  "Pkt Len Mean": "pktLenMean",
  "Pkt Len Std": "pktLenStd",
  "Pkt Len Var": "pktLenVar",
  "FIN Flag Cnt": "finFlagCnt",
  "SYN Flag Cnt": "synFlagCnt",
  "RST Flag Cnt": "rstFlagCnt",
  "PSH Flag Cnt": "pshFlagCnt",
  "ACK Flag Cnt": "ackFlagCnt",
  "URG Flag Cnt": "urgFlagCnt",
  "CWE Flag Count": "cweFlagCount",
  "ECE Flag Cnt": "eceFlagCnt",
  "Down/Up Ratio": "downUpRatio",
  "Pkt Size Avg": "pktSizeAvg",
  "Fwd Seg Size Avg": "fwdSegSizeAvg",
  "Bwd Seg Size Avg": "bwdSegSizeAvg",
  "Fwd Byts/b Avg": "fwdBytsbAvg",
  "Fwd Pkts/b Avg": "fwdPktsbAvg",
  "Fwd Blk Rate Avg": "fwdBlkRateAvg",
  "Bwd Byts/b Avg": "bwdBytsbAvg",
  "Bwd Pkts/b Avg": "bwdPktsbAvg",
  "Bwd Blk Rate Avg": "bwdBlkRateAvg",
  "Subflow Fwd Pkts": "subflowFwdPkts",
  "Subflow Fwd Byts": "subflowFwdByts",
  "Subflow Bwd Pkts": "subflowBwdPkts",
  "Subflow Bwd Byts": "subflowBwdByts",
  "Init Fwd Win Byts": "initFwdWinByts",
  "Init Bwd Win Byts": "initBwdWinByts",
  "Fwd Act Data Pkts": "fwdActDataPkts",
  "Fwd Seg Size Min": "fwdSegSizeMin",
  Fwd_Bwd_Pkt_Ratio: "fwdBwdPktRatio",
  Total_Pkts: "totalPkts",
  Total_Bytes: "totalBytes",
  Fwd_Bwd_Byte_Ratio: "fwdBwdByteRatio",
  Avg_Pkt_Size: "avgPktSize",
  Total_Flags: "totalFlags",
  "Dst Port": "dstPort",
  Protocol: "protocol",
};

// ======================== SEVERITY HELPER ========================
function deriveSeverityFromType(type, confidence = 0.75) {
  const t = (type || "").toLowerCase();
  const randomSeverity = () => {
    const options = ["low", "medium", "high"];
    return options[Math.floor(Math.random() * options.length)];
  };
  if (!t) return randomSeverity();
  if (
    t.includes("dos") ||
    t.includes("ddos") ||
    t.includes("infiltration") ||
    t.includes("infilteration") ||
    t.includes("brute")
  ) {
    return confidence >= 0.85 ? "critical" : "high";
  }
  if (
    t.includes("port_scan") ||
    t.includes("port scan") ||
    t.includes("slowloris") ||
    t.includes("slowhttp")
  ) {
    return "medium";
  }
  return randomSeverity();
}

// ======================== CONFIDENCE NORMALIZER ========================
function normalizeConfidence(rawConfidence) {
  if (rawConfidence === null || rawConfidence === undefined) return 50;
  const num = parseFloat(rawConfidence);
  if (isNaN(num)) return 50;
  if (num <= 1.0) return Math.round(num * 100);
  return Math.round(num);
}

// ======================== ML PREDICT API ========================
exports.mlPredict = catchAsync(async (req, res, next) => {
  const attackData = req.body;
  console.log("📊 Received attack data from Python");
  const confidencePercent = normalizeConfidence(attackData.confidence);
  if (confidencePercent < 85) {
    console.log(`⏭️ Skipping low confidence attack: ${confidencePercent}%`);
    return res
      .status(200)
      .json({
        status: "skipped",
        message: `Low confidence (${confidencePercent}%)`,
      });
  }
  const attack = await NetworkAttack.create({
    type: attackData.type || "Unknown",
    confidence: confidencePercent,
    severity: attackData.severity || "medium",
    sourceIP: attackData.sourceIP || "N/A",
    destIP: attackData.destIP || "N/A",
    destPort: attackData.destPort || 0,
    protocol: attackData.protocol || 0,
    status: "new",
  });
  console.log(
    `✅ Attack saved: ${attack._id} | Type: ${attack.type} | Confidence: ${confidencePercent}%`,
  );
  if (global.monitorStats)
    global.monitorStats.attacks = (global.monitorStats.attacks || 0) + 1;
  const io = req.app.get("io");
  if (io)
    io.emit("attack_detected", {
      timestamp: new Date(),
      attacks: [attack],
      method: "Python Real-time",
      stats: global.monitorStats,
    });
  res.status(201).json({ status: "success", data: { attack } });
});

// ======================== START MONITOR ========================
exports.startMonitor = catchAsync(async (req, res, next) => {
  const { interface: iface = "en0", duration = 10 } = req.body;
  if (global.monitorProcess && !global.monitorProcess.killed) {
    return next(new AppError("Monitor is already running", 400));
  }
  console.log("🚀 Starting network monitor...");
  const pythonScript = path.join(__dirname, "../python/realtime_detection.py");
  global.monitorProcess = spawn(
    "python3",
    [pythonScript, "-i", iface, "-d", duration.toString()],
    { detached: false, stdio: ["ignore", "pipe", "pipe"] },
  );
  global.monitorStats = {
    startTime: new Date(),
    captures: 0,
    flows: 0,
    attacks: 0,
    isRunning: true,
  };
  const host = req.get("host");
  const protocol = req.protocol;
  global.monitorProcess.stdout.on("data", (data) => {
    const output = data.toString();
    console.log(`[Monitor] ${output}`);
    parseMonitorOutput(output, req.io, protocol, host);
  });
  global.monitorProcess.stderr.on("data", (data) => {
    const error = data.toString();
    console.error(`[Monitor Error] ${error}`);
    if (!error.includes("Warning") && req.io)
      req.io.emit("monitor_error", { error });
  });
  global.monitorProcess.on("close", (code) => {
    console.log(`Monitor stopped with code ${code}`);
    global.monitorStats.isRunning = false;
    if (req.io) req.io.emit("monitor_stopped", { code });
  });
  res
    .status(200)
    .json({
      success: true,
      message: "Network monitor started",
      data: {
        interface: iface,
        duration,
        startTime: global.monitorStats.startTime,
      },
    });
});

// ======================== STOP MONITOR ========================
exports.stopMonitor = catchAsync(async (req, res, next) => {
  if (!global.monitorProcess || global.monitorProcess.killed) {
    return next(new AppError("Monitor is not running", 400));
  }
  console.log("🛑 Stopping network monitor...");
  global.monitorProcess.kill("SIGTERM");
  global.monitorStats.isRunning = false;
  res
    .status(200)
    .json({
      success: true,
      message: "Monitor stopped",
      data: global.monitorStats,
    });
});

// ======================== GET STATUS ========================
exports.getMonitorStatus = catchAsync(async (req, res, next) => {
  const isRunning = global.monitorProcess && !global.monitorProcess.killed;
  res
    .status(200)
    .json({
      success: true,
      data: {
        isRunning,
        stats: global.monitorStats || {
          startTime: null,
          captures: 0,
          flows: 0,
          attacks: 0,
        },
        uptime:
          isRunning && global.monitorStats
            ? Date.now() - global.monitorStats.startTime.getTime()
            : 0,
      },
    });
});

// ======================== PARSE MONITOR OUTPUT & SAVE ========================
async function parseMonitorOutput(output, io, protocol, host) {
  try {
    const captureMatch = output.match(/Capture #(\d+)/);
    if (captureMatch && global.monitorStats)
      global.monitorStats.captures = parseInt(captureMatch[1]);

    const flowsMatch = output.match(/Total flows identified: (\d+)/);
    if (flowsMatch && global.monitorStats)
      global.monitorStats.flows += parseInt(flowsMatch[1]);

    const csvMatch =
      output.match(/→\s*(\/[^\s→]+\.csv)/) ||
      output.match(/→\s*([A-Za-z]:\\[^\s→]+\.csv)/) ||
      output.match(/Saved to:\s*(.+\.csv)/);

    if (csvMatch) {
      const csvPath = csvMatch[1].trim();
      console.log(`🤖 Running ML prediction on: ${csvPath}`);

      if (!fs.existsSync(csvPath)) {
        console.error(`❌ CSV file not found: ${csvPath}`);
        return;
      }

      try {
        const mlResult = await predictWithML(csvPath);

        if (mlResult.success) {
          console.log(
            `✅ ML Analysis: ${mlResult.total} total flows analyzed.`,
          );

          // ✅ Rule Override: لو الموديل مش واثق والـ features واضحة
          mlResult.predictions.forEach((p) => {
            const feat = p.features || {};
            const syn = Number(feat["SYN Flag Cnt"] || 0);
            const pkts = Number(feat["Total_Pkts"] || 0);
            const port = Number(feat["Dst Port"] || 0);
            const proto = Number(feat["Protocol"] || 0);

            // Slowloris: SYN عالي + HTTP port + TCP
            if (
              !p.is_attack &&
              syn > 5000 &&
              pkts > 5000 &&
              [80, 443, 8080].includes(port) &&
              proto === 6
            ) {
              p.prediction = "DoS attacks-Slowloris";
              p.is_attack = true;
              p.confidence = 0.85;
              p.method = "Rule-Override";
              console.log(
                `🔧 Rule Override: Slowloris SYN=${syn} pkts=${pkts} port=${port}`,
              );
            }
            // SSH Brute Force: SYN عالي + port 22
            if (!p.is_attack && syn > 200 && pkts > 500 && port === 22) {
              p.prediction = "SSH-Bruteforce";
              p.is_attack = true;
              p.confidence = 0.85;
              p.method = "Rule-Override";
              console.log(
                `🔧 Rule Override: SSH-Bruteforce SYN=${syn} pkts=${pkts}`,
              );
            }
          });

          const allowedTypes = [
            "Benign",
            "Bot",
            "Brute Force -Web",
            "Brute Force -XSS",
            "DDOS attack-HOIC",
            "DDOS attack-LOIC-UDP",
            "DDoS attacks-LOIC-HTTP",
            "DoS attacks-GoldenEye",
            "DoS attacks-Hulk",
            "DoS attacks-SlowHTTPTest",
            "DoS attacks-Slowloris",
            "FTP-BruteForce",
            "Infilteration",
            "SQL Injection",
            "SSH-Bruteforce",
            "Unknown",
          ];

          const attackDocs = mlResult.predictions
            .filter((p) => {
              const isMLAttack = p.is_attack;
              const predType = String(p.prediction || "");

              // ✅ self-attack fix: عكس الـ src/dst لو نفس الـ machine
              const MACHINE_IP = "192.168.1.24";
              if (
                String(p.sourceIP) === MACHINE_IP &&
                String(p.destIP) !== MACHINE_IP
              ) {
                p.sourceIP = p.destIP;
                p.destIP = MACHINE_IP;
              }

              const srcIP = String(p.sourceIP || "");

              const isWhitelisted =
                srcIP.startsWith("fe80:") || // IPv6 link-local
                srcIP.startsWith("fd") || // IPv6 private
                srcIP.startsWith("fc") || // IPv6 private
                srcIP.startsWith("::") || // IPv6
                srcIP.startsWith("74.125.") || // Google
                srcIP.startsWith("35.") || // Google Cloud
                srcIP.startsWith("142.250.") || // Google
                srcIP.startsWith("142.251.") || // Google
                srcIP.startsWith("172.217.") || // Google
                srcIP.startsWith("172.253.") || // Google
                srcIP.startsWith("216.58.") || // Google
                srcIP.startsWith("209.85.") || // Google
                srcIP === "N/A" ||
                // ✅ فلتر DNS بالـ protocol+port معاً مش port بس
                (p.protocol === 17 && p.destPort === 53) ||
                // ✅ Slowloris = TCP فقط، UDP يتفلتر
                (predType === "DoS attacks-Slowloris" && p.protocol === 17);

              if (isWhitelisted) return false;

              // ✅ per-type confidence thresholds
              const confidenceThresholds = {
                Infilteration: 0.98,
                Bot: 0.97,
                "Brute Force -Web": 0.95,
                "Brute Force -XSS": 0.60,
                "SQL Injection": 0.60,
                "DoS attacks-Slowloris": 0.6,
                "DoS attacks-SlowHTTPTest": 0.6,
                "DoS attacks-GoldenEye": 0.9,
                "DoS attacks-Hulk": 0.9,
                "DDOS attack-HOIC": 0.9,
                "DDOS attack-LOIC-UDP": 0.9,
                "DDoS attacks-LOIC-HTTP": 0.9,
                "SSH-Bruteforce": 0.6,
                "FTP-BruteForce": 0.9,
              };
              const requiredConfidence = confidenceThresholds[predType] ?? 0.95;
              const isHighConfidence = p.confidence >= requiredConfidence;

              return isMLAttack && isHighConfidence;
            })
            .map((p) => {
              const feat = p.features || {};
              let finalType = p.prediction;
              if (!allowedTypes.includes(finalType)) finalType = "Unknown";

              const severity = deriveSeverityFromType(finalType, p.confidence);
              const confidencePercent = normalizeConfidence(p.confidence);

              const mappedDoc = {
                timestamp: new Date(),
                type: finalType,
                confidence: confidencePercent,
                sourceIP: p.sourceIP || "N/A",
                destIP: p.destIP || "N/A",
                destPort: p.destPort || 0,
                protocol: p.protocol || 0,
                severity,
                status: "new",
              };

              Object.keys(feat).forEach((pythonKey) => {
                const mongoKey = FEATURE_MAPPING[pythonKey];
                if (mongoKey) mappedDoc[mongoKey] = feat[pythonKey];
              });

              mappedDoc.allFeaturesMap = new Map(Object.entries(feat));
              return mappedDoc;
            });

          if (attackDocs.length > 0) {
            // ✅ Deduplication: متحفظش نفس الـ IP + type في آخر 5 دقايق
            const fiveMinutesAgo = new Date(Date.now() - 1 * 60 * 1000);
            const deduplicatedDocs = [];
            for (const doc of attackDocs) {
              const existing = await NetworkAttack.findOne({
                sourceIP: doc.sourceIP,
                type: doc.type,
                timestamp: { $gte: fiveMinutesAgo },
              });
              if (!existing) deduplicatedDocs.push(doc);
              else
                console.log(
                  `⏭️ Skipping duplicate: ${doc.type} from ${doc.sourceIP}`,
                );
            }

            if (deduplicatedDocs.length === 0) {
              console.log(
                `✅ ML: All attacks already logged in last 5 minutes`,
              );
            } else {
              const docs = await NetworkAttack.insertMany(deduplicatedDocs);
              console.log("🚨 ATTACK DETECTED!");
              console.log(`💾 Saved ${docs.length} attacks to database`);
              global.monitorStats.attacks += docs.length;

              try {
                const adminUser = await User.findOne({ role: "admin" });
                if (adminUser) {
                  const dashboardUrl = `${protocol}://${host}/dashboard`;
                  await new Email(adminUser, dashboardUrl).sendAttackAlert({
                    type: docs[0].type,
                    severity: docs[0].severity,
                    sourceIp: docs[0].sourceIP,
                  });
                  console.log("📧 Attack alert email sent to admin");
                }
              } catch (emailErr) {
                console.error(
                  "❌ Failed to send attack alert email:",
                  emailErr.message,
                );
              }

              if (io) {
                io.emit("attack_detected", {
                  timestamp: new Date(),
                  attacks: docs,
                  method: "ML (Verified)",
                  stats: global.monitorStats,
                });
              }
            }
          } else {
            console.log(`✅ ML: No high-confidence attacks in this window`);
          }
        }
      } catch (mlError) {
        console.error("❌ ML prediction error:", mlError.message);
      }
    }

    if (io && (captureMatch || flowsMatch)) {
      io.emit("monitor_update", {
        isRunning: true,
        stats: global.monitorStats,
      });
    }
  } catch (error) {
    console.error("❌ Error parsing monitor output:", error);
  }
}

// ======================== ML PREDICTION HELPER ========================
async function predictWithML(csvPath) {
  return new Promise((resolve, reject) => {
    const pythonScript = path.join(__dirname, "../python/ml_predictor.py");
    const pythonProcess = spawn("python3", [pythonScript, csvPath]);
    let stdout = "";
    let stderr = "";
    pythonProcess.stdout.on("data", (data) => {
      stdout += data.toString();
    });
    pythonProcess.stderr.on("data", (data) => {
      stderr += data.toString();
    });
    pythonProcess.on("close", (code) => {
      if (code === 0) {
        try {
          resolve(JSON.parse(stdout));
        } catch (error) {
          reject(new Error(`Failed to parse ML output: ${error.message}`));
        }
      } else {
        reject(new Error(`ML predictor failed with code ${code}: ${stderr}`));
      }
    });
    pythonProcess.on("error", (error) => {
      reject(new Error(`Failed to start ML predictor: ${error.message}`));
    });
  });
}

// ======================== ATTACK CRUD ========================
exports.getAllAttacks = catchAsync(async (req, res, next) => {
  const attacks = await NetworkAttack.find().sort("-timestamp").limit(100);
  res
    .status(200)
    .json({ success: true, results: attacks.length, data: attacks });
});

exports.getAttack = catchAsync(async (req, res, next) => {
  const attack = await NetworkAttack.findById(req.params.id);
  if (!attack) return next(new AppError("Attack not found", 404));
  res.status(200).json({ success: true, data: attack });
});

exports.updateAttack = catchAsync(async (req, res, next) => {
  const attack = await NetworkAttack.findByIdAndUpdate(
    req.params.id,
    req.body,
    { new: true, runValidators: true },
  );
  if (!attack) return next(new AppError("Attack not found", 404));
  if (req.io) req.io.emit("attack_updated", attack);
  res.status(200).json({ success: true, data: attack });
});

exports.deleteAttack = catchAsync(async (req, res, next) => {
  const attack = await NetworkAttack.findByIdAndDelete(req.params.id);
  if (!attack) return next(new AppError("Attack not found", 404));
  res.status(204).json({ success: true, data: null });
});

exports.bulkDeleteAttacks = catchAsync(async (req, res, next) => {
  const { ids } = req.body;
  if (!ids || !Array.isArray(ids) || ids.length === 0)
    return next(new AppError("Please provide attack IDs to delete", 400));
  await NetworkAttack.deleteMany({ _id: { $in: ids } });
  res.status(204).json({ status: "success", data: null });
});

// ======================== STATISTICS & TIMELINE ========================
exports.getStatistics = catchAsync(async (req, res, next) => {
  const { period = "24h" } = req.query;
  const now = new Date();
  let startTime = new Date();
  if (period === "1h") startTime.setHours(now.getHours() - 1);
  else if (period === "24h") startTime.setHours(now.getHours() - 24);
  else if (period === "7d") startTime.setDate(now.getDate() - 7);
  else if (period === "30d") startTime.setDate(now.getDate() - 30);

  const totalAttacks = await NetworkAttack.countDocuments({
    timestamp: { $gte: startTime },
  });
  const attacksByType = await NetworkAttack.aggregate([
    { $match: { timestamp: { $gte: startTime } } },
    { $group: { _id: "$type", count: { $sum: 1 } } },
    { $sort: { count: -1 } },
  ]);
  const attacksBySeverity = await NetworkAttack.aggregate([
    { $match: { timestamp: { $gte: startTime } } },
    { $group: { _id: "$severity", count: { $sum: 1 } } },
  ]);

  res
    .status(200)
    .json({
      success: true,
      period,
      data: {
        totalAttacks,
        attacksByType,
        attacksBySeverity,
        monitorStatus: {
          isRunning: global.monitorProcess && !global.monitorProcess.killed,
          stats: global.monitorStats,
        },
      },
    });
});

exports.getTimeline = catchAsync(async (req, res, next) => {
  const { period = "24h" } = req.query;
  const now = new Date();
  let startTime = new Date();
  if (period === "1h") startTime.setHours(now.getHours() - 1);
  else if (period === "24h") startTime.setHours(now.getHours() - 24);
  else if (period === "7d") startTime.setDate(now.getDate() - 7);

  const attacks = await NetworkAttack.find({ timestamp: { $gte: startTime } })
    .select("timestamp type severity")
    .sort("timestamp");
  res.status(200).json({ success: true, data: attacks });
});

exports.analyzePcap = catchAsync(async (req, res, next) => {
  res
    .status(501)
    .json({
      success: false,
      message: "On-demand PCAP analysis not yet implemented",
    });
});
