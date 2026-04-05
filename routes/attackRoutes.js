const express = require("express");
const NetworkAttack = require("../models/networkAttackModel");

const router = express.Router();

// PATCH /api/attacks/:id/block
// Simulation-only: mark attack as "blocked" in DB
router.patch("/:id/block", async (req, res) => {
  try {
    const attack = await NetworkAttack.findByIdAndUpdate(
      req.params.id,
      { status: "blocked" },
      { new: true },
    );

    if (!attack) {
      return res.status(404).json({
        success: false,
        message: "Attack not found",
      });
    }

    // Notify any real-time dashboards listening
    if (req.io) {
      req.io.emit("attack_updated", attack);
    }

    return res.status(200).json({
      success: true,
      data: attack,
    });
  } catch (err) {
    console.error("Error blocking attack:", err);
    return res.status(500).json({
      success: false,
      message: "Failed to block attack",
    });
  }
});

module.exports = router;

