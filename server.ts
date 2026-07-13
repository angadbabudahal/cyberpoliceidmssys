import express from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import nodemailer from "nodemailer";
import dotenv from "dotenv";
import crypto from "crypto";

dotenv.config();

// ─── Firestore REST API Helpers ───────────────────────────────────────────────

/** Convert JS values to Firestore REST API field format */
function toFirestoreValue(val: any): any {
  if (val === null || val === undefined) return { nullValue: null };
  if (typeof val === "string") return { stringValue: val };
  if (typeof val === "boolean") return { booleanValue: val };
  if (typeof val === "number")
    return Number.isInteger(val)
      ? { integerValue: String(val) }
      : { doubleValue: val };
  if (Array.isArray(val)) {
    if (val.length === 0) return { arrayValue: { values: [] } };
    return { arrayValue: { values: val.map(toFirestoreValue) } };
  }
  if (typeof val === "object") {
    const fields: Record<string, any> = {};
    for (const [k, v] of Object.entries(val)) {
      fields[k] = toFirestoreValue(v);
    }
    return { mapValue: { fields } };
  }
  return { stringValue: String(val) };
}

/** Sign in anonymously via Firebase Auth REST API → returns { idToken, uid } */
async function getAnonymousAuth(): Promise<{
  idToken: string;
  uid: string;
} | null> {
  const apiKey = process.env.FIREBASE_API_KEY;
  if (!apiKey) {
    console.error("FIREBASE_API_KEY is not set");
    return null;
  }

  try {
    const res = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=${apiKey}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ returnSecureToken: true }),
      }
    );
    const data = await res.json();
    if (data.idToken && data.localId) {
      return { idToken: data.idToken, uid: data.localId };
    }
    console.warn("Anonymous sign-in failed:", JSON.stringify(data));
    return null;
  } catch (err) {
    console.error("Failed to get anonymous ID token:", err);
    return null;
  }
}

/** Generate a random Firestore-style document ID (20 alphanumeric characters) */
function generateDocId(): string {
  const chars =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const bytes = crypto.randomBytes(20);
  let id = "";
  for (let i = 0; i < 20; i++) {
    id += chars[bytes[i] % chars.length];
  }
  return id;
}

/**
 * Create a Firestore document using the commit API.
 * Uses updateTransforms for server timestamps (required by security rules: createdAt == request.time).
 * @param serverTimestampFields - field names that should be set to REQUEST_TIME
 */
async function createFirestoreDocument(
  collectionPath: string,
  docId: string,
  docData: Record<string, any>,
  serverTimestampFields: string[],
  idToken: string
): Promise<boolean> {
  const projectId = process.env.FIREBASE_PROJECT_ID;
  const apiKey = process.env.FIREBASE_API_KEY;
  const databaseId =
    process.env.FIREBASE_FIRESTORE_DATABASE_ID || "(default)";

  if (!projectId || !apiKey) {
    throw new Error("Firebase project ID or API key not configured");
  }

  const docName = `projects/${projectId}/databases/${databaseId}/documents/${collectionPath}/${docId}`;

  // Build fields object, excluding server-timestamp fields (they'll be set by transforms)
  const fields: Record<string, any> = {};
  for (const [key, value] of Object.entries(docData)) {
    if (!serverTimestampFields.includes(key)) {
      fields[key] = toFirestoreValue(value);
    }
  }

  // Build server timestamp transforms
  const updateTransforms = serverTimestampFields.map((fieldPath) => ({
    fieldPath,
    setToServerValue: "REQUEST_TIME",
  }));

  const commitUrl = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/${databaseId}/documents:commit?key=${apiKey}`;

  const commitBody = {
    writes: [
      {
        update: {
          name: docName,
          fields,
        },
        // Only create, fail if the doc already exists
        currentDocument: { exists: false },
        updateTransforms,
      },
    ],
  };

  console.log(
    "[Firestore] Committing document:",
    docId,
    "to",
    collectionPath
  );

  const res = await fetch(commitUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${idToken}`,
    },
    body: JSON.stringify(commitBody),
  });

  const resultText = await res.text();

  if (!res.ok) {
    console.error(
      `[Firestore] Commit failed (${res.status}):`,
      resultText
    );
    let errorMsg = `Firestore write failed (${res.status})`;
    try {
      const parsed = JSON.parse(resultText);
      errorMsg = parsed.error?.message || errorMsg;
    } catch {}
    throw new Error(errorMsg);
  }

  console.log("[Firestore] Document created successfully:", docId);
  return true;
}

// ─── Express Server ───────────────────────────────────────────────────────────

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  // ── API Routes ──

  /**
   * POST /api/submit-complaint
   * Server-side complaint submission via Firestore REST commit API.
   * Uses anonymous auth + server timestamps to satisfy security rules.
   */
  app.post("/api/submit-complaint", async (req, res) => {
    try {
      const {
        complainantName,
        complainantEmail,
        description,
        incidentType,
        incidentDate,
        isVerified,
        documents,
      } = req.body;

      if (!complainantName || !complainantEmail || !description) {
        return res
          .status(400)
          .json({ success: false, error: "Missing required fields" });
      }

      // 1. Authenticate anonymously
      const authResult = await getAnonymousAuth();
      if (!authResult) {
        return res.status(500).json({
          success: false,
          error:
            "Authentication failed. Check FIREBASE_API_KEY in .env",
        });
      }

      // 2. Generate document ID and tracking ID upfront
      //    (so we don't need a separate update, which security rules may block)
      const docId = generateDocId();
      const trackingId = docId.substring(0, 12).toUpperCase();

      // 3. Validate incident type against the Firestore rule whitelist
      const validTypes = [
        "Social Media Harassment",
        "Financial Fraud",
        "Hacking",
        "Identity Theft",
        "Other",
      ];
      const safeIncidentType = validTypes.includes(incidentType)
        ? incidentType
        : "Other";

      // 4. Build the complaint document
      //    createdAt and updatedAt are NOT included here — they'll be set
      //    via server timestamp transforms to satisfy: incoming().createdAt == request.time
      const complaintDoc = {
        complainantName,
        complainantEmail,
        description,
        incidentType: safeIncidentType,
        incidentDate:
          incidentDate || new Date().toISOString().split("T")[0],
        isVerified: false, // Security rule: isVerified must be false on create
        documents: documents || [],
        trackingId,
        status: "Pending", // Security rule: status must be "Pending" on create
        priority: "Low",
        creatorId: "", // Security rule: creatorId == "" || creatorId == auth.uid
      };

      // 5. Write to Firestore with server timestamps
      await createFirestoreDocument(
        "complaints",
        docId,
        complaintDoc,
        ["createdAt", "updatedAt"], // These fields get REQUEST_TIME
        authResult.idToken
      );

      // 6. Fire-and-forget: send officer notification email
      const host = process.env.SMTP_HOST;
      const smtpUser = process.env.SMTP_USER;
      const smtpPass = process.env.SMTP_PASS;
      const officerEmail =
        process.env.OFFICER_EMAIL || "dahalangad@gmail.com";
      if (host && smtpUser && smtpPass) {
        const appUrl =
          process.env.APP_URL || `http://localhost:${PORT}`;
        const transporter = nodemailer.createTransport({
          host,
          port: parseInt(process.env.SMTP_PORT || "587"),
          secure: parseInt(process.env.SMTP_PORT || "587") === 465,
          auth: { user: smtpUser, pass: smtpPass },
        });
        transporter
          .sendMail({
            from: `"Nepal Police IDMS" <${smtpUser}>`,
            to: officerEmail,
            subject: `New Cybercrime Complaint: ${safeIncidentType}`,
            html: `<div style="font-family:sans-serif;max-width:600px;margin:auto;border:1px solid #eee;padding:20px;border-radius:10px;">
              <h2 style="color:#2563eb;">New Complaint Filed</h2>
              <p><strong>Complainant:</strong> ${complainantName}</p>
              <p><strong>Incident Type:</strong> ${safeIncidentType}</p>
              <hr style="border:0;border-top:1px solid #eee;" />
              <p><strong>Description:</strong></p>
              <p style="background:#f9fafb;padding:15px;border-radius:5px;font-style:italic;">${description}</p>
              <div style="margin-top:30px;text-align:center;">
                <a href="${appUrl}/officer/case/${docId}" style="background:#2563eb;color:white;padding:12px 24px;border-radius:8px;text-decoration:none;font-weight:bold;display:inline-block;">Check Case &amp; Update Status</a>
              </div>
            </div>`,
          })
          .catch((err: any) =>
            console.error("Email notification failed:", err)
          );
      }

      console.log(
        `[Submit] Complaint ${docId} filed successfully (tracking: ${trackingId})`
      );
      res.json({ success: true, complaintId: docId, trackingId });
    } catch (error: any) {
      console.error("Server complaint submission error:", error);
      res
        .status(500)
        .json({ success: false, error: error.message || "Server error" });
    }
  });

  /** POST /api/verify-recaptcha */
  app.post("/api/verify-recaptcha", async (req, res) => {
    const { token } = req.body;
    const secret = process.env.RECAPTCHA_SECRET_KEY;

    if (!secret) {
      console.warn(
        "reCAPTCHA secret not configured. Skipping verification."
      );
      return res.json({ success: true });
    }

    try {
      const response = await fetch(
        "https://www.google.com/recaptcha/api/siteverify",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: `secret=${secret}&response=${token}`,
        }
      );
      const data = await response.json();
      res.json({ success: data.success });
    } catch (error) {
      console.error("reCAPTCHA validation failed:", error);
      res
        .status(500)
        .json({ success: false, error: "Validation server error" });
    }
  });

  /** POST /api/send-officer-email */
  app.post("/api/send-officer-email", async (req, res) => {
    const { complaintId, complainantName, incidentType, description } =
      req.body;

    const host = process.env.SMTP_HOST;
    const port = parseInt(process.env.SMTP_PORT || "587");
    const user = process.env.SMTP_USER;
    const pass = process.env.SMTP_PASS;
    const officerEmail =
      process.env.OFFICER_EMAIL || "dahalangad@gmail.com";
    const appUrl = process.env.APP_URL || `http://localhost:${PORT}`;

    if (!host || !user || !pass) {
      console.warn("SMTP credentials not configured. Email not sent.");
      return res
        .status(200)
        .json({ success: false, message: "SMTP not configured" });
    }

    const transporter = nodemailer.createTransport({
      host,
      port,
      secure: port === 465,
      auth: { user, pass },
    });

    const caseLink = `${appUrl}/officer/case/${complaintId}`;

    const mailOptions = {
      from: `"Nepal Police IDMS" <${user}>`,
      to: officerEmail,
      subject: `New Cybercrime Complaint: ${incidentType}`,
      html: `
        <div style="font-family: sans-serif; max-width: 600px; margin: auto; border: 1px solid #eee; padding: 20px; border-radius: 10px;">
          <h2 style="color: #2563eb;">New Complaint Filed</h2>
          <p><strong>Complainant:</strong> ${complainantName}</p>
          <p><strong>Incident Type:</strong> ${incidentType}</p>
          <hr style="border: 0; border-top: 1px solid #eee;" />
          <p><strong>Description:</strong></p>
          <p style="background: #f9fafb; padding: 15px; border-radius: 5px; font-style: italic;">${description}</p>
          <div style="margin-top: 30px; text-align: center;">
            <a href="${caseLink}" style="background: #2563eb; color: white; padding: 12px 24px; border-radius: 8px; text-decoration: none; font-weight: bold; display: inline-block;">
              Check Case &amp; Update Status
            </a>
          </div>
          <p style="font-size: 10px; color: #9ca3af; margin-top: 40px; text-align: center;">
            This is an automated notification from Nepal Police IDMS.
          </p>
        </div>
      `,
    };

    try {
      await transporter.sendMail(mailOptions);
      res.json({ success: true });
    } catch (error) {
      console.error("Email sending failed:", error);
      res
        .status(500)
        .json({ success: false, error: "Failed to send email" });
    }
  });

  // ── Frontend Serving ──

  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
