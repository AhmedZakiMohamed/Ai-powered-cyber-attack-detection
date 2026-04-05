require("dotenv").config();
const express = require("express");
const mongoose = require("mongoose");
const bodyParser = require("body-parser");
const cors = require("cors");
const http = require("http");
const cookieParser = require('cookie-parser');
const socketIO = require("socket.io");
const connectDB = require("./utils/dbConnect");
const axios = require("axios");
const networkRoutes = require("./routes/networkRoutes");
const attackRoutes = require("./routes/attackRoutes");
const userRoutes = require("./routes/userRoutes");
const pendingInvitesRoutes = require("./routes/pendingInvitesRoutes");
const viewRoutes = require("./routes/viewRoutes");
const path = require("path");

// Connect to database
connectDB();

const app = express();
const PORT = process.env.PORT || 3000;

// Create HTTP server for Socket.IO
const server = http.createServer(app);

// Setup Socket.IO
const io = socketIO(server, {
  cors: {
    origin: process.env.FRONTEND_URL || "*",
    methods: ["GET", "POST", "PATCH", "DELETE"],
  },
});

// Socket.IO connection handler
io.on("connection", (socket) => {
  console.log("🔌 WebSocket client connected:", socket.id);

  // Send initial connection message
  socket.emit("connected", { message: "Connected to attack detection system" });

  socket.on("disconnect", () => {
    console.log("🔌 WebSocket client disconnected:", socket.id);
  });
});

// Make io accessible in all routes
app.use((req, res, next) => {
  req.io = io;
  next();
});
app.set('view engine', 'pug');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, 'public')));

// Middleware
app.use(cookieParser());
app.use(cors());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

// Logging middleware (optional but useful)
app.use((req, res, next) => {
  console.log(`${req.method} ${req.path}`);
  next();
});

// ==================== Routes ====================

// Health check endpoint
app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    status: "healthy",
    timestamp: new Date().toISOString(),
    database:
      mongoose.connection.readyState === 1 ? "connected" : "disconnected",
    uptime: process.uptime(),
  });
});

app.use("/api/users", userRoutes);
app.use("/api/network", networkRoutes);
app.use("/api/attacks", attackRoutes);
app.use("/api/invites", pendingInvitesRoutes);
app.use("/", viewRoutes);

// 404 handler must be after all routes
app.all("*", (req, res) => {
  res.status(404).json({
    success: false,
    message: `Can't find ${req.originalUrl} on this server!`,
  });
});

// Global error handler
app.use((err, req, res, next) => {
  const statusCode = err.statusCode || 500;
  const status = err.status || "error";

  console.error("Error:", err);

  res.status(statusCode).json({
    success: false,
    status: status,
    message: err.message,
    ...(process.env.NODE_ENV === "development" && { stack: err.stack }),
  });
});

// Initialize global variables for monitoring
global.monitorProcess = null;
global.monitorStats = {
  startTime: null,
  captures: 0,
  flows: 0,
  attacks: 0,
  isRunning: false,
};

// ==================== AUTO-START MONITOR ====================

// Auto-start Monitor Configuration
const AUTO_START_MONITOR = process.env.AUTO_START_MONITOR !== "false"; // default: true
const MONITOR_INTERFACE = process.env.MONITOR_INTERFACE || "en0";
const MONITOR_DURATION = parseInt(process.env.MONITOR_DURATION || "10");
const STARTUP_DELAY = parseInt(process.env.STARTUP_DELAY || "5000"); // 5 seconds

/**
 * Auto-start network monitor when server is ready
 */
async function startNetworkMonitor() {
  if (!AUTO_START_MONITOR) {
    console.log(
      "ℹ️  Auto-start monitor is disabled (set AUTO_START_MONITOR=true to enable)",
    );
    return;
  }

  console.log("⏳ Waiting for server to be ready...");

  // Wait for server to be fully ready
  await new Promise((resolve) => setTimeout(resolve, STARTUP_DELAY));

  try {
    console.log("🚀 Auto-starting network monitor...");
    console.log(`   Interface: ${MONITOR_INTERFACE}`);
    console.log(`   Duration: ${MONITOR_DURATION}s per capture`);

    const response = await axios.post(
      `http://localhost:${PORT}/api/network/monitor/start`,
      {
        interface: MONITOR_INTERFACE,
        duration: MONITOR_DURATION,
      },
      {
        timeout: 10000, // 10 second timeout
      },
    );

    if (response.data.success) {
      console.log("✅ Network monitor started successfully");
      console.log(
        `   Start Time: ${new Date(response.data.data.startTime).toLocaleString()}`,
      );
    } else {
      console.log("⚠️  Network monitor start returned unsuccessful response");
    }
  } catch (error) {
    console.error("❌ Failed to auto-start network monitor:", error.message);
    console.log("   You can start it manually using:");
    console.log(`   POST http://localhost:${PORT}/api/network/monitor/start`);
    console.log("   Or run:");
    console.log(
      `   curl -X POST http://localhost:${PORT}/api/network/monitor/start -H "Content-Type: application/json" -d '{"interface":"${MONITOR_INTERFACE}","duration":${MONITOR_DURATION}}'`,
    );
  }
}

// ==================== Graceful Shutdown ====================

// Graceful shutdown handler
async function gracefulShutdown(signal) {
  console.log(`\n👋 ${signal} received. Shutting down gracefully...`);

  // Stop monitor if running
  if (global.monitorProcess && !global.monitorProcess.killed) {
    console.log("🛑 Stopping network monitor...");
    try {
      global.monitorProcess.kill("SIGTERM");
      console.log("✅ Monitor stopped");
    } catch (error) {
      console.error("⚠️  Error stopping monitor:", error.message);
    }
  }

  // Close server
  server.close(() => {
    console.log("✅ HTTP server closed");

    // Close database connection
    mongoose.connection.close(false, () => {
      console.log("✅ Database connection closed");
      console.log("💤 Process terminated gracefully");
      process.exit(0);
    });
  });

  // Force exit after 10 seconds if graceful shutdown fails
  setTimeout(() => {
    console.error("⚠️  Forcing shutdown after timeout");
    process.exit(1);
  }, 10000);
}

// Listen for termination signals
process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));
process.on("SIGINT", () => gracefulShutdown("SIGINT"));

// Handle uncaught exceptions
process.on("uncaughtException", (error) => {
  console.error("💥 Uncaught Exception:", error);
  gracefulShutdown("UNCAUGHT_EXCEPTION");
});

// Handle unhandled promise rejections
process.on("unhandledRejection", (reason, promise) => {
  console.error("💥 Unhandled Rejection at:", promise, "reason:", reason);
  // Don't shutdown on unhandled rejection, just log it
  // This prevents PM2 restart loops
  console.error(
    "⚠️  Application will continue running. Please fix the rejection source.",
  );
});

// ==================== Start Server ====================

// Start server
server.listen(PORT, () => {
  console.log(
    "\n╔═══════════════════════════════════════════════════════════╗",
  );
  console.log("║     AI-Powered Cyber Attack Detection System             ║");
  console.log("╚═══════════════════════════════════════════════════════════╝");
  console.log(`\n✅ Server running on port ${PORT}`);
  console.log(`✅ WebSocket server ready`);
  console.log(
    `✅ Database: ${mongoose.connection.readyState === 1 ? "Connected" : "Connecting..."}`,
  );
  console.log(`✅ Environment: ${process.env.NODE_ENV || "development"}`);
  console.log(
    `✅ Auto-Start Monitor: ${AUTO_START_MONITOR ? "Enabled" : "Disabled"}`,
  );
  console.log("\nAvailable endpoints:");
  console.log("  GET    /api/health");
  console.log("  POST   /api/network/monitor/start");
  console.log("  POST   /api/network/monitor/stop");
  console.log("  GET    /api/network/monitor/status");
  console.log("  GET    /api/network/attacks");
  console.log("  GET    /api/network/attacks/:id");
  console.log("  PATCH  /api/network/attacks/:id");
  console.log("  DELETE /api/network/attacks/:id");
  console.log("  GET    /api/network/stats");
  console.log("  GET    /api/network/timeline");
  console.log("  POST   /api/network/analyze");
  console.log("\n" + "─".repeat(60) + "\n");

  // Signal PM2 that the app is ready
  if (process.send) {
    process.send("ready");
  }

  // Auto-start network monitor (skip in test mode)
  if (process.env.NODE_ENV !== "test") {
    startNetworkMonitor().catch((error) => {
      console.error("Error in auto-start monitor:", error);
    });
  }
});

module.exports = app; // Export the app for testing purposes
