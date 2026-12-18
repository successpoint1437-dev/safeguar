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
    createdAt: ts,
    updatedAt: ts,
  };
}

function buildScanPayload(uid, ts) {
  return {
    userId: uid,
    localScanId: 42,
    module: "SMS",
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

test("Unauthenticated context: denies all reads and writes", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  const past = new Date(Date.now() - 2000);

  await assertFails(unauthDb.collection("users").doc(ALICE_UID).get());
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).set(buildProfilePayload(ALICE_UID, past)));
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).collection("scans").get());
  await assertFails(
    unauthDb.collection("users").doc(ALICE_UID).collection("scans").doc("scan_42").set(buildScanPayload(ALICE_UID, past))
  );
  await assertFails(unauthDb.collection("users").doc(ALICE_UID).collection("callers").get());
});

test("UserProfile: owner create, partial update, immutable & ghost-field guards", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const past = new Date(Date.now() - 5000);

  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).set(buildProfilePayload(ALICE_UID, past))
  );
  await assertSucceeds(aliceDb.collection("users").doc(ALICE_UID).get());

  // Listing top-level /users collection is forbidden
  await assertFails(aliceDb.collection("users").get());

  // Valid partial update
  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).update({
      sensitivityMode: "STRICT",
      autoQuarantineEnabled: false,
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Reject immutable createdAt mutation
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      createdAt: new Date(Date.now() - 500),
      updatedAt: new Date(Date.now() - 500),
    })
  );

  // Reject tampered future timestamp
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      sensitivityMode: "BALANCED",
      updatedAt: new Date(Date.now() + 60000),
    })
  );

  // Reject ghost field / role escalation
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).update({
      isAdmin: true,
      updatedAt: new Date(Date.now() - 500),
    })
  );
});

test("CloudScanRecord: owner create, list, restore/feedback partial updates, and validation bounds", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const past = new Date(Date.now() - 5000);
  const scanRef = aliceDb.collection("users").doc(ALICE_UID).collection("scans").doc("scan_42");

  // Valid create (no @DocumentId "id", no null userFeedback)
  await assertSucceeds(scanRef.set(buildScanPayload(ALICE_UID, past)));

  // List subcollection (aligned with CloudSyncRepository observeScans)
  await assertSucceeds(
    aliceDb.collection("users").doc(ALICE_UID).collection("scans").orderBy("clientTimestampMillis", "desc").get()
  );

  // Partial update: restore quarantined item
  await assertSucceeds(
    scanRef.update({
      quarantined: false,
      protectionAction: "ALLOWED",
      userFeedback: "Marked legitimate by user",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Partial update: submit feedback only
  await assertSucceeds(
    scanRef.update({
      userFeedback: "Confirmed Accurate",
      updatedAt: new Date(Date.now() - 500),
    })
  );

  // Reject writing "@DocumentId" id field inside document body
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).collection("scans").doc("scan_99").set({
      ...buildScanPayload(ALICE_UID, past),
      id: "scan_99",
    })
  );

  // Reject explicit null userFeedback
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).collection("scans").doc("scan_100").set({
      ...buildScanPayload(ALICE_UID, past),
      userFeedback: null,
    })
  );

  // Reject out-of-range score or invalid module enum
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).collection("scans").doc("scan_101").set({
      ...buildScanPayload(ALICE_UID, past),
      calibratedScore: 1.5,
    })
  );
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).collection("scans").doc("scan_102").set({
      ...buildScanPayload(ALICE_UID, past),
      module: "UNKNOWN_MOD",
    })
  );

  // Owner delete succeeds
  await assertSucceeds(scanRef.delete());
});

test("CloudCallerRule: owner create/update/list & cross-user isolation", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const past = new Date(Date.now() - 5000);

  const bobCallerRef = bobDb.collection("users").doc(BOB_UID).collection("callers").doc("num_18005550000");
  await assertSucceeds(bobCallerRef.set(buildCallerPayload(BOB_UID, past)));

  // Valid update on Bob's caller rule
  await assertSucceeds(
    bobCallerRef.update({
      riskCategory: "LOWER_RISK",
      lastScore: 0.02,
      lastAction: "ALLOWED",
      whitelisted: true,
      blacklisted: false,
      lastReason: "User trusted caller",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Bob can list his own callers
  await assertSucceeds(bobDb.collection("users").doc(BOB_UID).collection("callers").get());

  // Cross-user isolation: Alice cannot read, list, create, update, or delete Bob's data
  await assertFails(aliceDb.collection("users").doc(BOB_UID).get());
  await assertFails(aliceDb.collection("users").doc(BOB_UID).collection("scans").get());
  await assertFails(aliceDb.collection("users").doc(BOB_UID).collection("callers").get());
  await assertFails(aliceDb.collection("users").doc(BOB_UID).collection("callers").doc("num_18005550000").get());
  await assertFails(
    aliceDb.collection("users").doc(BOB_UID).collection("callers").doc("num_18005550000").update({
      whitelisted: true,
      updatedAt: new Date(Date.now() - 500),
    })
  );
  await assertFails(aliceDb.collection("users").doc(BOB_UID).collection("callers").doc("num_18005550000").delete());
});
