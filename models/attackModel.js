const mongoose = require("mongoose");

const attackSchema = new mongoose.Schema(
  {
    attackType: {
      type: String,
      required: [true, "Attack type is required"],
    },
    riskLevel: {
      type: String,
      required: [true, "Risk level is required"],
      enum: ["Low", "Medium", "High", "Critical"],
    },
    sourceIp: {
      type: String,
      required: [true, "Source IP is required"],
    },
    dateTime: {
      type: Date,
      required: [true, "Date and time is required"],
      default: Date.now,
    },
    duration: {
      type: Number,
      required: [true, "Duration is required"],
    },
    status: {
      type: String,
      required: [true, "Status is required"],
      enum: ["detected", "blocked"],
      default: "detected",
    },

    // Network Flow Features
    dstPort: {
      type: Number,
      required: true,
    },
    protocol: {
      type: Number,
      required: true,
    },
    flowDuration: {
      type: Number,
      required: true,
    },
    totFwdPkts: {
      type: Number,
      required: true,
    },
    totBwdPkts: {
      type: Number,
      required: true,
    },
    totLenFwdPkts: {
      type: Number,
      required: true,
    },
    totLenBwdPkts: {
      type: Number,
      required: true,
    },

    // Forward Packet Length Features
    fwdPktLenMax: {
      type: Number,
      required: true,
    },
    fwdPktLenMin: {
      type: Number,
      required: true,
    },
    fwdPktLenMean: {
      type: Number,
      required: true,
    },
    fwdPktLenStd: {
      type: Number,
      required: true,
    },

    // Backward Packet Length Features
    bwdPktLenMax: {
      type: Number,
      required: true,
    },
    bwdPktLenMin: {
      type: Number,
      required: true,
    },
    bwdPktLenMean: {
      type: Number,
      required: true,
    },
    bwdPktLenStd: {
      type: Number,
      required: true,
    },

    // Flow IAT (Inter-Arrival Time) Features
    flowIATMean: {
      type: Number,
      required: true,
    },
    flowIATStd: {
      type: Number,
      required: true,
    },
    flowIATMax: {
      type: Number,
      required: true,
    },
    flowIATMin: {
      type: Number,
      required: true,
    },

    // Forward IAT Features
    fwdIATTot: {
      type: Number,
      required: true,
    },
    fwdIATMean: {
      type: Number,
      required: true,
    },
    fwdIATStd: {
      type: Number,
      required: true,
    },
    fwdIATMax: {
      type: Number,
      required: true,
    },
    fwdIATMin: {
      type: Number,
      required: true,
    },

    // Backward IAT Features
    bwdIATTot: {
      type: Number,
      required: true,
    },
    bwdIATMean: {
      type: Number,
      required: true,
    },
    bwdIATStd: {
      type: Number,
      required: true,
    },
    bwdIATMax: {
      type: Number,
      required: true,
    },
    bwdIATMin: {
      type: Number,
      required: true,
    },

    // Flag Features
    fwdPSHFlags: {
      type: Number,
      required: true,
    },
    bwdPSHFlags: {
      type: Number,
      required: true,
    },
    fwdURGFlags: {
      type: Number,
      required: true,
    },
    bwdURGFlags: {
      type: Number,
      required: true,
    },

    // Header Length Features
    fwdHeaderLen: {
      type: Number,
      required: true,
    },
    bwdHeaderLen: {
      type: Number,
      required: true,
    },

    // Packets per Second Features
    fwdPktsPerSec: {
      type: Number,
      required: true,
    },
    bwdPktsPerSec: {
      type: Number,
      required: true,
    },

    // Packet Length Statistics
    pktLenMin: {
      type: Number,
      required: true,
    },
    pktLenMax: {
      type: Number,
      required: true,
    },
    pktLenMean: {
      type: Number,
      required: true,
    },
    pktLenStd: {
      type: Number,
      required: true,
    },
    pktLenVar: {
      type: Number,
      required: true,
    },

    // TCP Flag Counts
    finFlagCnt: {
      type: Number,
      required: true,
    },
    synFlagCnt: {
      type: Number,
      required: true,
    },
    rstFlagCnt: {
      type: Number,
      required: true,
    },
    pshFlagCnt: {
      type: Number,
      required: true,
    },
    ackFlagCnt: {
      type: Number,
      required: true,
    },
    urgFlagCnt: {
      type: Number,
      required: true,
    },
    cweFlagCount: {
      type: Number,
      required: true,
    },
    eceFlagCnt: {
      type: Number,
      required: true,
    },

    // Additional Features
    downUpRatio: {
      type: Number,
      required: true,
    },
    pktSizeAvg: {
      type: Number,
      required: true,
    },
    fwdSegSizeAvg: {
      type: Number,
      required: true,
    },
    bwdSegSizeAvg: {
      type: Number,
      required: true,
    },

    // Bulk Features
    fwdBytsBAvg: {
      type: Number,
      required: true,
    },
    fwdPktsBAvg: {
      type: Number,
      required: true,
    },
    fwdBlkRateAvg: {
      type: Number,
      required: true,
    },
    bwdBytsBAvg: {
      type: Number,
      required: true,
    },
    bwdPktsBAvg: {
      type: Number,
      required: true,
    },
    bwdBlkRateAvg: {
      type: Number,
      required: true,
    },

    // Subflow Features
    subflowFwdPkts: {
      type: Number,
      required: true,
    },
    subflowFwdByts: {
      type: Number,
      required: true,
    },
    subflowBwdPkts: {
      type: Number,
      required: true,
    },
    subflowBwdByts: {
      type: Number,
      required: true,
    },

    // Window Size Features
    initFwdWinByts: {
      type: Number,
      required: true,
    },
    initBwdWinByts: {
      type: Number,
      required: true,
    },

    // Active Data Features
    fwdActDataPkts: {
      type: Number,
      required: true,
    },
    fwdSegSizeMin: {
      type: Number,
      required: true,
    },

    // Ratio and Total Features
    fwdBwdPktRatio: {
      type: Number,
      required: true,
    },
    totalPkts: {
      type: Number,
      required: true,
    },
    totalBytes: {
      type: Number,
      required: true,
    },
    fwdBwdByteRatio: {
      type: Number,
      required: true,
    },
    avgPktSize: {
      type: Number,
      required: true,
    },
    totalFlags: {
      type: Number,
      required: true,
    },
  },
  {
    timestamps: true,
  },
);
attackSchema.index({ sourceIp: 1 });
attackSchema.index({ dateTime: -1 });
attackSchema.index({ status: 1 });
attackSchema.index({ riskLevel: 1 });

module.exports = mongoose.model('Attack',attackSchema);
