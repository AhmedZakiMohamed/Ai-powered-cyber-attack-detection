const mongoose = require("mongoose");

const networkAttackSchema = new mongoose.Schema(
  {
    timestamp: {
      type: Date,
      default: Date.now,
      index: true,
    },

    // ========================================
    // 1. Attack Metadata
    // ========================================
    type: {
      type: String,
      required: true,
      default: "Unknown",
    },
    confidence: {
      type: Number,
      min: 0,
      max: 100,
      required: true,
    },
    severity: {
      type: String,
      enum: ["low", "medium", "high", "critical"],
      default: "medium",
      index: true,
    },
    status: {
      type: String,
      enum: ["new", "investigating", "resolved", "false_positive"],
      default: "new",
      index: true,
    },

    // ========================================
    // 2. Network Information
    // ========================================
    sourceIP: { type: String, default: "N/A" },
    destIP: { type: String, default: "N/A" },
    destPort: { type: Number, default: 0 },
    protocol: { type: Number, default: 0 },
    dstPort: { type: Number, default: 0 }, // من الفيتشرز

    // ========================================
    // 3. Flow Basic Statistics
    // ========================================
    flowDuration: { type: Number, default: 0 },
    totFwdPkts: { type: Number, default: 0 },
    totBwdPkts: { type: Number, default: 0 },
    totlenFwdPkts: { type: Number, default: 0 },
    totlenBwdPkts: { type: Number, default: 0 },

    // ========================================
    // 4. Forward Packet Length Statistics
    // ========================================
    fwdPktLenMax: { type: Number, default: 0 },
    fwdPktLenMin: { type: Number, default: 0 },
    fwdPktLenMean: { type: Number, default: 0 },
    fwdPktLenStd: { type: Number, default: 0 },

    // ========================================
    // 5. Backward Packet Length Statistics
    // ========================================
    bwdPktLenMax: { type: Number, default: 0 },
    bwdPktLenMin: { type: Number, default: 0 },
    bwdPktLenMean: { type: Number, default: 0 },
    bwdPktLenStd: { type: Number, default: 0 },

    // ========================================
    // 6. Flow IAT (Inter-Arrival Time) Statistics
    // ========================================
    flowIatMean: { type: Number, default: 0 },
    flowIatStd: { type: Number, default: 0 },
    flowIatMax: { type: Number, default: 0 },
    flowIatMin: { type: Number, default: 0 },

    // ========================================
    // 7. Forward IAT Statistics
    // ========================================
    fwdIatTot: { type: Number, default: 0 },
    fwdIatMean: { type: Number, default: 0 },
    fwdIatStd: { type: Number, default: 0 },
    fwdIatMax: { type: Number, default: 0 },
    fwdIatMin: { type: Number, default: 0 },

    // ========================================
    // 8. Backward IAT Statistics
    // ========================================
    bwdIatTot: { type: Number, default: 0 },
    bwdIatMean: { type: Number, default: 0 },
    bwdIatStd: { type: Number, default: 0 },
    bwdIatMax: { type: Number, default: 0 },
    bwdIatMin: { type: Number, default: 0 },

    // ========================================
    // 9. TCP Flags (Forward/Backward)
    // ========================================
    fwdPshFlags: { type: Number, default: 0 },
    bwdPshFlags: { type: Number, default: 0 },
    fwdUrgFlags: { type: Number, default: 0 },
    bwdUrgFlags: { type: Number, default: 0 },

    // ========================================
    // 10. Header Lengths
    // ========================================
    fwdHeaderLen: { type: Number, default: 0 },
    bwdHeaderLen: { type: Number, default: 0 },

    // ========================================
    // 11. Packets per Second
    // ========================================
    fwdPktss: { type: Number, default: 0 },
    bwdPktss: { type: Number, default: 0 },

    // ========================================
    // 12. Overall Packet Length Statistics
    // ========================================
    pktLenMin: { type: Number, default: 0 },
    pktLenMax: { type: Number, default: 0 },
    pktLenMean: { type: Number, default: 0 },
    pktLenStd: { type: Number, default: 0 },
    pktLenVar: { type: Number, default: 0 },

    // ========================================
    // 13. TCP Flag Counts
    // ========================================
    finFlagCnt: { type: Number, default: 0 },
    synFlagCnt: { type: Number, default: 0 },
    rstFlagCnt: { type: Number, default: 0 },
    pshFlagCnt: { type: Number, default: 0 },
    ackFlagCnt: { type: Number, default: 0 },
    urgFlagCnt: { type: Number, default: 0 },
    cweFlagCount: { type: Number, default: 0 },
    eceFlagCnt: { type: Number, default: 0 },

    // ========================================
    // 14. Ratios and Averages
    // ========================================
    downUpRatio: { type: Number, default: 0 },
    pktSizeAvg: { type: Number, default: 0 },
    fwdSegSizeAvg: { type: Number, default: 0 },
    bwdSegSizeAvg: { type: Number, default: 0 },

    // ========================================
    // 15. Bulk Transfer Features
    // ========================================
    fwdBytsbAvg: { type: Number, default: 0 },
    fwdPktsbAvg: { type: Number, default: 0 },
    fwdBlkRateAvg: { type: Number, default: 0 },
    bwdBytsbAvg: { type: Number, default: 0 },
    bwdPktsbAvg: { type: Number, default: 0 },
    bwdBlkRateAvg: { type: Number, default: 0 },

    // ========================================
    // 16. Subflow Features
    // ========================================
    subflowFwdPkts: { type: Number, default: 0 },
    subflowFwdByts: { type: Number, default: 0 },
    subflowBwdPkts: { type: Number, default: 0 },
    subflowBwdByts: { type: Number, default: 0 },

    // ========================================
    // 17. Initial Window Bytes
    // ========================================
    initFwdWinByts: { type: Number, default: 0 },
    initBwdWinByts: { type: Number, default: 0 },

    // ========================================
    // 18. Active Data Packets
    // ========================================
    fwdActDataPkts: { type: Number, default: 0 },

    // ========================================
    // 19. Minimum Segment Size
    // ========================================
    fwdSegSizeMin: { type: Number, default: 0 },

    // ========================================
    // 🌟 20. NEW CUSTOM FEATURES (6 features)
    // ========================================
    fwdBwdPktRatio: { type: Number, default: 0 },
    totalPkts: { type: Number, default: 0 },
    totalBytes: { type: Number, default: 0 },
    fwdBwdByteRatio: { type: Number, default: 0 },
    avgPktSize: { type: Number, default: 0 },
    totalFlags: { type: Number, default: 0 },

    // ========================================
    // 21. Additional Info
    // ========================================
    pcapFile: { type: String },
    notes: { type: String },

    // ========================================
    // 22. Raw Features Backup (للحفظ الكامل)
    // ========================================
    allFeaturesMap: {
      type: Map,
      of: mongoose.Schema.Types.Mixed,
    },
  },
  {
    timestamps: true,
  }
);

// Indexes for performance
networkAttackSchema.index({ timestamp: -1, severity: 1 });
networkAttackSchema.index({ type: 1 });
networkAttackSchema.index({ sourceIP: 1 });

module.exports = mongoose.model("NetworkAttack", networkAttackSchema);