// routes/networkRoutes.js
const express = require('express');
const networkController = require('../controllers/networkController');
// const { protect, restrictTo } = require('../controllers/authController'); // لو عندك auth

const router = express.Router();

// Monitor Control (يحتاج admin permissions)
router.post('/monitor/start', 
    // protect, 
    // restrictTo('admin'),
    networkController.startMonitor
);
// ML Prediction endpoint
router.post('/predict', networkController.mlPredict);
router.post('/monitor/stop',
    // protect, 
    // restrictTo('admin'),
    networkController.stopMonitor
);

router.get('/monitor/status', networkController.getMonitorStatus);

// Attacks Management
router.get('/attacks', networkController.getAllAttacks);

router.delete('/attacks/bulk-delete', 
    // protect, 
    // restrictTo('admin'),
    networkController.bulkDeleteAttacks
);

router.get('/attacks/:id', networkController.getAttack);
router.patch('/attacks/:id', 
    // protect,
    networkController.updateAttack
);
router.delete('/attacks/:id', 
    // protect, 
    // restrictTo('admin'),
    networkController.deleteAttack
);

// Statistics
router.get('/stats', networkController.getStatistics);
router.get('/timeline', networkController.getTimeline);

// On-demand Analysis
router.post('/analyze', 
    // protect,
    networkController.analyzePcap
);

module.exports = router;