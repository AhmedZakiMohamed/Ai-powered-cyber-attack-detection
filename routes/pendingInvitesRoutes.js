const express = require("express");
const pendingInviteController = require("../controllers/pendingInviteController");
const authController = require("../controllers/authController");

const router = express.Router();

router.post("/request-access", pendingInviteController.requestAccess);

router.use(authController.protect);
router.use(authController.restrictTo("admin"));

router.get("/", pendingInviteController.getAllInvites);
router.post("/accept/:id", pendingInviteController.acceptInvite);
router.delete("/reject/:id", pendingInviteController.rejectInvite); 

module.exports = router;
