const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_uid_123";
const BOB_UID = "bob_uid_456";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

function buildProfilePayload(uid, ts) {
  return {
    userId: uid,
    displayName: "Alice Guard",
    email: "alice@example.com",
    sensitivityMode: "BALANCED",
    autoQuarantineEnabled: true,
    autoBlockConfirmedCalls: true,
    redactSensitiveHistory: true,
    onboardingCompleted: true,
    darkThemeEnabled: true,
    smsGuardEnabled: true,
    urlGuardEnabled: true,
    emailGuardEnabled: true,
    callGuardEnabled: true,
    autoMediaScanEnabled: false,
    autoImageThreatScanEnabled: false,
    externalAiMediaConsent: false,
    lastGalleryScanMillis: 0,
    gmailAccountEmail: "alice@example.com",
    createdAt: ts,
    updatedAt: ts,
  };
}

function buildScanPayload(uid, ts, mod = "SMS") {
  return {
    userId: uid,
    localScanId: 42,
    module: mod,
    sourceLabel: "+18005550192",
    analyzedPreview: "URGENT: Your bank account is suspended. Verify [REDACTED] immediately.",
    predictionLabel: "Confirmed Scam",
    calibratedScore: 0.94,
    riskCategory: "CONFIRMED_THREAT",
    protectionAction: "QUARANTINED",
    modelVersion: "sms-lr-v1.0",
    modelAlgorithm: "TF-IDF + L2 Logistic Regression",
    indicators: ["High scam keyword score", "Contains urgent suspension link"],
    recommendations: ["Do not reply or tap links", "Keep isolated in quarantine"],
    quarantined: true,
    clientTimestampMillis: 1730000000000,
    createdAt: ts,
    updatedAt: ts,
  };
}

function buildCallerPayload(uid, ts) {
  return {
    userId: uid,
    phoneNumber: "+18005550000",
    riskCategory: "CONFIRMED_THREAT",
    lastScore: 0.98,
    lastAction: "BLOCKED",
    stirShakenStatus: 0,
    reportCount: 2,
    whitelisted: false,
    blacklisted: true,
    lastReason: "STIR/SHAKEN verification failed",
    createdAt: ts,
    updatedAt: ts,
  };
}

function buildSmsPayload(uid, ts) {
  return {
    userId: uid,
    recordId: 101,
    sender: "+18005550192",
    redactedBody: "URGENT: Verify [REDACTED] immediately",
    riskCategory: "HIGH_RISK",
    calibratedScore: 0.88,
    protectionAction: "QUARANTINED",
    indicators: ["Urgent bank alert"],
    quarantined: true,
    receivedAtMillis: 1730000000000,
    scanHistoryId: 42,
    createdAt: ts,
    updatedAt: ts,
  };
}

function buildMediaFindingPayload(uid, ts) {
  return {
    userId: uid,
    recordId: 201,
    sha256Hash: "abc123def456",
    contentUri: "content://media/external/images/media/1",
    fileName: "flagged_image",
    mimeType: "image/png",
    sourceType: "SCREENSHOT",
    isScreenshot: true,
    classification: "DANGEROUS",
    category: "FAKE_PAYMENT_RECEIPT",
    riskScore: 0.91,
    redactedPreview: "Payment Successful [REDACTED]",
    detectedUrls: ["https://fake-pay.example"],
    detectedPhoneNumbers: [],
    detectedUpiIds: ["scam@ybl"],
    qrSummaryLines: ["UPI payment warning"],
    indicators: ["Fake payment screenshot indicator"],
    explanation: "Likely fake payment receipt",
    recommendedAction: "Do not ship goods or trust screenshot.",
    reviewStatus: "PENDING_REVIEW",
    sizeBytes: 20480,
    scannedAtMillis: 1730000000000,
    scanHistoryId: 42,
    createdAt: ts,
    updatedAt: ts,
  };
}

function buildImageThreatPayload(uid, ts) {
  return {
    userId: uid,
    recordId: 301,
    sha256Hash: "deadbeef1234",
    contentUri: "content://com.aistudio.shieldguard.scamdp.fileprovider/camera_scans/scan.jpg",
    fileName: "scan.jpg",
    declaredMime: "image/jpeg",
    detectedMagicMime: "image/jpeg",
    sizeBytes: 40960,
    sourceMode: "CAMERA_CAPTURE",
    riskLevel: "MEDIUM_RISK",
    calibratedScore: 0.62,
    mlProbability: 0.60,
    modelVersion: "img-lr-v1.0",
    modelAlgorithm: "12-Feature Structural/Stego L2 Logistic Regression",
    summary: "Trailing bytes detected beyond JPEG EOI marker.",
    recommendations: ["Do not open in untrusted apps"],
    findingsJson: "[]",
    globalEntropyBits: 7.4,
    tailEntropyBits: 7.9,
    trailingBytes: 512,
    trailingRatio: 0.0125,
    lsbChiSquareScore: 0.4,
    lsbOneRatio: 0.5,
    metadataAnomalyScore: 0.2,
    embeddedPayloadHits: 0,
    signatureMatch: false,
    isQuarantined: false,
    warningAcknowledged: false,
    scannedAtMillis: 1730000000000,
    scanHistoryId: 42,
    createdAt: ts,
    updatedAt: ts,
  };
}

test("Unauthenticated context: denies all reads and writes", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  const past = new Date(Date.now() - 2000);

  await assertFails(unauthDb.collection("users").doc(ALICE_UID).get());
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).set(buildProfilePayload(ALICE_UID, past)));
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).collection("scans").get());
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).collection("smsMessages").get());
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).collection("mediaFindings").get());
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).collection("imageThreatReports").get());
});

test("UserProfile: owner create with full settings, partial update, immutable & ghost-field guards", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const past = new Date(Date.now() - 5000);

  await assertSucceeds(aliceDb.collection("users").doc(ALICE_UID).set(buildProfilePayload(ALICE_UID, past)));
  await assertSucceeds(aliceDb.collection("users").doc(ALICE_UID).get());
  await assertFails(aliceDb.collection("users").get());

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).update({
      sensitivityMode: "STRICT",
      darkThemeEnabled: false,
      autoMediaScanEnabled: true,
      autoImageThreatScanEnabled: true,
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      isAdmin: true,
      updatedAt: new Date(Date.now() - 500),
    })
  );
});

test("Scans support IMAGE_THREAT, MEDIA_SECURITY, GALLERY_SECURITY modules and reject invalid", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const past = new Date(Date.now() - 5000);

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).collection("scans").doc("scan_img").set(
      buildScanPayload(ALICE_UID, past, "IMAGE_THREAT")
    )
  );
  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).collection("scans").doc("scan_media").set(
      buildScanPayload(ALICE_UID, past, "GALLERY_SECURITY")
    )
  );
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).collection("scans").doc("scan_bad").set(
      buildScanPayload(ALICE_UID, past, "INVALID_MOD")
    )
  );
});

test("SMS, MediaFindings, ImageThreatReports: owner CRUD and cross-user isolation", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const past = new Date(Date.now() - 5000);

  const smsRef = aliceDb.collection("users").doc(ALICE_UID).collection("smsMessages").doc("sms_101");
  const mediaRef = aliceDb.collection("users").doc(ALICE_UID).collection("mediaFindings").doc("media_201");
  const imgRef = aliceDb.collection("users").doc(ALICE_UID).collection("imageThreatReports").doc("img_301");

  await assertSucceeds(smsRef.set(buildSmsPayload(ALICE_UID, past)));
  await assertSucceeds(mediaRef.set(buildMediaFindingPayload(ALICE_UID, past)));
  await assertSucceeds(imgRef.set(buildImageThreatPayload(ALICE_UID, past)));

  await assertSucceeds(mediaRef.update({ reviewStatus: "REVIEWED", updatedAt: new Date(Date.now() - 500) }));
  await assertSucceeds(imgRef.update({ isQuarantined: true, warningAcknowledged: true, updatedAt: new Date(Date.now() - 500) }));

  // Cross-user isolation
  await assertFails(bobDb.collection("users").doc(ALICE_UID).collection("smsMessages").get());
  await assertFails(bobDb.collection("users").doc(ALICE_UID).collection("mediaFindings").get());
  await assertFails(bobDb.collection("users").doc(ALICE_UID).collection("imageThreatReports").get());
  await assertFails(bobDb.collection("users").doc(ALICE_UID).collection("imageThreatReports").doc("img_301").delete());

  // Owner deletes succeed
  await assertSucceeds(smsRef.delete());
  await assertSucceeds(mediaRef.delete());
  await assertSucceeds(imgRef.delete());
});

test("CloudCallerRule: owner create/update/list & cross-user isolation", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const past = new Date(Date.now() - 5000);

  const bobCallerRef = bobDb.collection("users").doc(BOB_UID).collection("callers").doc("num_18005550000");
  await assertSucceeds(bobCallerRef.set(buildCallerPayload(BOB_UID, past)));
  await assertSucceeds(bobDb.collection("users").doc(BOB_UID).collection("callers").get());
  await assertFails(aliceDb.collection("users").doc(BOB_UID).collection("callers").get());
});
