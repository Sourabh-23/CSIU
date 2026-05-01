require("dotenv").config();
const hpp = require("hpp");
const cors = require("cors");
const cron = require("node-cron");
const helmet = require("helmet");
const express = require("express");
const compression = require("compression");
const cookieParser = require("cookie-parser");
const Logger = require("./app/common/Logger");
const rateLimit = require("express-rate-limit");
const RequestAndResponseLogger = require("./app/common/RequestAndResponseLogger");
const path = require("path");
const AuthRoutes = require("./app/routes/auth");
const GuestRoutes = require("./app/routes/guest");
const DataRoutes = require("./app/routes/auth/report");
const DropdownAuthRoutes = require("./app/routes/auth/dropdown");
const RefreshTokenRoutes = require("./app/routes/refreshToken");
const VerifyToken = require("./app/middleware/VerifyToken");
const MasterRoutes = require("./app/routes/auth/masterRoutes");
const secretConfig = require("./app/config/secretConfig");
const AdminRoutes = require("./app/routes/auth/admin");
const SchoolAdminRoutes = require("./app/routes/auth/schoolAdminRoutes");
const ForumRoutes = require("./app/routes/auth/forumRoutes");

const SanitizeMiddleware = require("./app/middleware/SanitizeMiddleware");

const mainDb = require("./app/database/MainDb");
const AWSClient = require("./app/common/helpers/AWSClient");

const verifyRefreshToken = require("./app/middleware/VerifyRefreshToken");
const AWSPublicClient = require("./app/common/helpers/AWSPublicClient");
const StripeClient = require("./app/common/helpers/StripeClient");
const JWTHelper = require("./app/common/helpers/JWTHelper");
const SecretHelper = require("./app/common/helpers/SecretHelper");
const EmailHelper = require("./app/common/helpers/EmailHelper");
const AuthorizeForumRole = require("./app/middleware/AuthorizeForumRole");
const EnrollmentRoutes = require("./app/routes/auth/enrollmentRoutes")
const SiteBaseTrainingRoutes = require("./app/routes/auth/sitebaseTrainingRoutes")
// const { connectToRedisClient } = require("./app/common/helpers/RedisHelper");

const app = express();
const commonRoutes = require("./app/routes/auth/commonRoutes");
const SSERoutes = require("./app/routes/sseRoutes")
const CYORoutes = require("./app/routes/auth/cyoRoutes");
const reportCron = require("./app/routes/cron");
app.disable("x-powered-by");
const {
  sendDailyEmailNotificationForSingleUser,
  sendDailyEmailNotificationForSystemAdmin,
} = require("./app/controller/auth/forum/EmailNotificationController");
const VerifyGuestToken = require("./app/middleware/VerifyGuestToken");

// Middleware: Apply the helmet middleware to set secure HTTP headers
app.use(
  helmet({
    contentSecurityPolicy: false, // Disable CSP since it's not needed for API
    //crossOriginResourcePolicy: { policy: "same-origin" },
    frameguard: { action: "deny" },
    hidePoweredBy: true,
    referrerPolicy: { policy: "no-referrer" },
    xssFilter: true, // Legacy; modern browsers ignore this
  })
);

app.use(compression());
app.use(cookieParser());
app.set("trust proxy", 1);

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 1000,
  message: "Too many requests from this IP, Please try again later.",
});

// app.use(limiter);

app.use("/api/uploads", express.static(path.join(__dirname, "uploads")));
app.use(express.json({ limit: "50mb" }));

app.use(
  express.urlencoded({ limit: "50mb", extended: true, parameterLimit: 100 })
);

// hpp middleware to protect against HTTP parameter pollution
app.use(hpp());

// Middleware: Enable Cross-Origin Resource Sharing (CORS)
const ENV = process.env.ENVIRONMENT || "development";

const originsMap = {
  development: [
    "http://localhost:3000",
    "https://main.d3dcmyujr7gkvh.amplifyapp.com",
    "https://www.dev-csiu-obpp.hexalytics.ai",
    "https://dev-csiu-obpp.hexalytics.ai",
  ],
  production: [
    "https://uat-csiu-obpp.hexalytics.ai",
    "https://www.uat-csiu-obpp.hexalytics.ai",
  ],
  prod: [
    "https://www.olweusprogram.org",
    "https://olweusprogram.org",
    "https://portal.olweusprogram.com",
  ],
};

const allowedOrigins = originsMap[ENV] || originsMap["development"];

// const allowedOrigins = [
//   "http://localhost:3000",
//   "https://www.dev-csiu-obpp.hexalytics.ai",
//   "https://dev-csiu-obpp.hexalytics.ai",
//   "https://main.d3dcmyujr7gkvh.amplifyapp.com",
//   "https://uat-csiu-obpp.hexalytics.ai",
//   "https://www.uat-csiu-obpp.hexalytics.ai",
//   "https://www.olweusprogram.org",
//   "https://olweusprogram.org",
//   "https://portal.olweusprogram.com",
// ];

const corsOptions = {
  origin: function (origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      callback(null, true);
    } else {
      callback(new Error("Not allowed by CORS"));
    }
  },
  credentials: true, // Required to allow cookies
  methods: ["GET", "PUT", "POST", "DELETE", "OPTIONS"], // 👈 Allowed methods
  allowedHeaders: ["Content-Type", "Authorization"], // 👈 Allowed headers
};
app.use(cors(corsOptions));


// app.use(function (req, res, next) {
//   res.setHeader("Access-Control-Allow-Origin", "*");
//   res.setHeader(
//     "Access-Control-Allow-Methods",
//     "GET, PUT, POST, DELETE, OPTIONS"
//   );
//   res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
//   res.setHeader("Access-Control-Allow-Credentials", true);
//   next();
// });
app.use(SanitizeMiddleware);
// Converts all query parameters to lower case

app.use((req, res, next) => {
  for (let key in req.query) {
    req.query[key.toLocaleLowerCase()] = req.query[key];
  }
  next();
});
app.use(RequestAndResponseLogger);
if (!global.logger) {
  global.logger = Logger;
}
process.on("unhandledRejection", (error, promise) => {
  console.log(error);
  logger.error("Unhandled Rejection at: Promise", promise, "reason", error);
});
process.on("uncaughtException", (error) => {
  logger.error("Uncaught Exception", error);
});

app.get("/healthcheck", (req, res) => {
  res.status(200).send("OK");
  console.log("OK")
});
app.use("/api/auth/admin", VerifyToken, AdminRoutes);
app.use("/api/auth", VerifyToken, AuthRoutes);
app.use("/api/auth/dropdown", VerifyToken, DropdownAuthRoutes);
app.use("/api/auth/master", VerifyToken, MasterRoutes);
app.use("/api/auth/forum", VerifyToken, AuthorizeForumRole, ForumRoutes);
app.use("/api/guest", GuestRoutes);
app.use("/api/auth/schoolAdmin", VerifyToken, SchoolAdminRoutes);
app.use("/api/refreshToken", verifyRefreshToken, RefreshTokenRoutes);

app.use("/api/auth/common", VerifyToken, commonRoutes);
app.use("/api/auth/cyo", VerifyToken, CYORoutes);

app.use("/api/auth/report", DataRoutes);
app.use("/api/enrollment",
  // VerifyGuestToken,
  EnrollmentRoutes)
// app.use("/api/cron", require("./app/routes/cron"));


app.use("/api/sse", SSERoutes);
app.use("/api/site-base-training",
  // VerifyGuestToken,
  SiteBaseTrainingRoutes)

// Global error handler
app.use((err, req, res, next) => {
  if (err.isMobile == 1) {
    return res.status(200).json({
      ErrorCode: 500,
      ErrorMessage: err.message,
    });
  }

  if (res.headersSent) {
    logger.error("Global Exception ", err);
    return next(err);
  }

  let response = {
    error: true,
    code: 500,
    message: process.env.ENVIRONMENT !== "production" ? err.stack : err.message,
    data: {},
  };

  if (err.hasOwnProperty("name") && err.name === "DatabaseError") {
    response.message =
      "We are facing some technical difficulties. Please try later.";
  }
  logger.error("Global Exception ", err);
  return res.status(response.code).json(response);
});

// app.listen(process.env.SERVER_PORT || 4001, async () => {
//   await secretConfig.init("your/secret/id");
//   logger.info("API Running On PORT : " + (process.env.SERVER_PORT || 4001));
//   const dbUser = secretConfig.SERVER_URL;
//   console.log("Database User:", dbUser);
// });

(async () => {
  try {
    const secrets = await secretConfig.init();
    console.log("Secrets initialized successfully:", secrets);
    await mainDb.init(secrets);
    await AWSClient.init(secrets);
    await AWSPublicClient.init(secrets);
    await StripeClient.init(secrets)
    JWTHelper.init(secrets);
    SecretHelper.init(secrets);
    EmailHelper.init(secrets);

    // create a redis connection
    // connectToRedisClient();

    const port = secrets.SERVER_PORT || 8080;

    app.listen(port, () => {
      logger.info("API Running On PORT : " + port);
      logger.info("BEAN STACK " + process.env.BEANSTACK_TEST_ENV);

    });

    cron.schedule(
      "30 8 * * *",
      async () => {
        try {
          logger.info("⏰ Running daily post summary cron at 8:30 AM IST");
          await reportCron();
        } catch (err) {
          logger.error("Error running daily email cron:", err);
        }
      },
      {
        timezone: "Asia/Kolkata",
      }
    );

    // ------------------ CRON JOB ------------------
    // Runs every day at 9 PM server time
    // cron.schedule("0 */2 * * *", async () => {
    //   try {
    //     logger.info("⏰ Running daily post summary cron at 8 PM");
    //     await sendDailyEmailNotificationForSingleUser();
    //     await sendDailyEmailNotificationForSystemAdmin();
    //   } catch (err) {
    // //     logger.error("Error running daily email cron:", err);
    // //   }
    // });
  } catch (err) {
    console.error("Failed to initialize secrets. Shutting down server.", err);
  }
})();
