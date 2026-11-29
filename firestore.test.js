const { describe, it, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");
const {
  initializeTestEnvironment,
  assertSucceeds,
  assertFails,
} = require("@firebase/rules-unit-testing");

const PROJECT_ID = "gen-lang-client-0078074431";
const ALICE = "user_alice_001";
const BOB = "user_bob_002";

let testEnv;

function pastDate(offsetMs = 5000) {
  return new Date(Date.now() - offsetMs);
}

describe("GaleriKatalog Firestore Security Rules", () => {
  before(async () => {
    const rules = fs.readFileSync("firestore.rules", "utf8");
    testEnv = await initializeTestEnvironment({
      projectId: PROJECT_ID,
      firestore: {
        host: "127.0.0.1",
        port: 8085,
        rules,
      },
    });
  });

  beforeEach(async () => {
    await testEnv.clearFirestore();
  });

  after(async () => {
    await testEnv.cleanup();
  });

  it("denies all unauthenticated reads and writes", async () => {
    const unauthDb = testEnv.unauthenticatedContext().firestore();
    await assertFails(
      unauthDb.collection("users").doc(ALICE).collection("albums").get()
    );
    await assertFails(
      unauthDb.collection("users").doc(ALICE).collection("albums").doc("alb1").set({
        userId: ALICE,
        title: "Kaos Polos",
        categoryType: "product",
        mediaCount: 0,
        createdAt: pastDate(),
        updatedAt: pastDate(),
      })
    );
    await assertFails(
      unauthDb.collection("otherCollection").doc("doc1").get()
    );
  });

  it("allows owner to create, list, rename, and delete product and fabric albums", async () => {
    const aliceDb = testEnv.authenticatedContext(ALICE).firestore();
    const albumsRef = aliceDb.collection("users").doc(ALICE).collection("albums");
    const createdAt = pastDate(10000);

    // Create product album (without optional coverUrl)
    await assertSucceeds(
      albumsRef.doc("prod_1").set({
        userId: ALICE,
        title: "Kemeja Linen",
        categoryType: "product",
        mediaCount: 0,
        createdAt,
        updatedAt: createdAt,
      })
    );

    // Create fabric album (with optional coverUrl)
    await assertSucceeds(
      albumsRef.doc("fab_1").set({
        userId: ALICE,
        title: "Katun Combed 30s",
        categoryType: "fabric",
        coverUrl: "https://example.com/fabric.jpg",
        mediaCount: 0,
        createdAt,
        updatedAt: createdAt,
      })
    );

    // Mirrors Kotlin observeAlbums query
    await assertSucceeds(albumsRef.orderBy("createdAt", "desc").get());

    // Rename album & update cover
    await assertSucceeds(
      albumsRef.doc("prod_1").update({
        title: "Kemeja Linen Premium",
        coverUrl: "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/",
        updatedAt: pastDate(1000),
      })
    );

    // Delete album
    await assertSucceeds(albumsRef.doc("fab_1").delete());
  });

  it("rejects invalid album payloads, unknown fields, and immutable field tampering", async () => {
    const aliceDb = testEnv.authenticatedContext(ALICE).firestore();
    const albumsRef = aliceDb.collection("users").doc(ALICE).collection("albums");
    const createdAt = pastDate(10000);

    // Invalid categoryType
    await assertFails(
      albumsRef.doc("bad_type").set({
        userId: ALICE,
        title: "Test",
        categoryType: "unknown",
        mediaCount: 0,
        createdAt,
        updatedAt: createdAt,
      })
    );

    // Empty title
    await assertFails(
      albumsRef.doc("empty_title").set({
        userId: ALICE,
        title: "",
        categoryType: "product",
        mediaCount: 0,
        createdAt,
        updatedAt: createdAt,
      })
    );

    // Extra undeclared field
    await assertFails(
      albumsRef.doc("extra_field").set({
        userId: ALICE,
        title: "Jaket",
        categoryType: "product",
        price: 150000,
        mediaCount: 0,
        createdAt,
        updatedAt: createdAt,
      })
    );

    // Invalid coverUrl protocol (javascript:/http:)
    await assertFails(
      albumsRef.doc("bad_cover").set({
        userId: ALICE,
        title: "Jaket",
        categoryType: "product",
        coverUrl: "http://insecure.example.com/img.jpg",
        mediaCount: 0,
        createdAt,
        updatedAt: createdAt,
      })
    );

    // Create valid album, then try mutating immutable categoryType and createdAt
    await assertSucceeds(
      albumsRef.doc("valid_1").set({
        userId: ALICE,
        title: "Celana Chino",
        categoryType: "product",
        mediaCount: 0,
        createdAt,
        updatedAt: createdAt,
      })
    );

    await assertFails(
      albumsRef.doc("valid_1").update({
        categoryType: "fabric",
        updatedAt: pastDate(1000),
      })
    );

    await assertFails(
      albumsRef.doc("valid_1").update({
        createdAt: pastDate(1000),
        updatedAt: pastDate(1000),
      })
    );
  });

  it("allows owner to add, list, and delete photos and videos with batch album updates", async () => {
    const aliceDb = testEnv.authenticatedContext(ALICE).firestore();
    const albumRef = aliceDb.collection("users").doc(ALICE).collection("albums").doc("alb_media");
    const mediaCol = albumRef.collection("media");
    const t0 = pastDate(10000);

    await assertSucceeds(
      albumRef.set({
        userId: ALICE,
        title: "Seri Batik Sutra",
        categoryType: "fabric",
        mediaCount: 0,
        createdAt: t0,
        updatedAt: t0,
      })
    );

    // Add photo + update album cover & mediaCount in one batch (mirrors GalleryRepository.addMedia)
    const batch1 = aliceDb.batch();
    batch1.set(mediaCol.doc("m_photo_1"), {
      userId: ALICE,
      albumId: "alb_media",
      mediaType: "photo",
      mediaUrl: "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/",
      createdAt: pastDate(5000),
      updatedAt: pastDate(5000),
    });
    batch1.update(albumRef, {
      mediaCount: 1,
      coverUrl: "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/",
      updatedAt: pastDate(5000),
    });
    await assertSucceeds(batch1.commit());

    // Add video with optional thumbnail
    await assertSucceeds(
      mediaCol.doc("m_video_1").set({
        userId: ALICE,
        albumId: "alb_media",
        mediaType: "video",
        mediaUrl: "https://example.com/clip.mp4",
        thumbnailUrl: "https://example.com/clip_thumb.jpg",
        createdAt: pastDate(3000),
        updatedAt: pastDate(3000),
      })
    );

    // Mirrors Kotlin observeAlbumMedia query
    await assertSucceeds(mediaCol.orderBy("createdAt", "desc").get());

    // Reject invalid mediaType
    await assertFails(
      mediaCol.doc("m_bad").set({
        userId: ALICE,
        albumId: "alb_media",
        mediaType: "audio",
        mediaUrl: "https://example.com/sound.mp3",
        createdAt: pastDate(2000),
        updatedAt: pastDate(2000),
      })
    );

    // Reject mismatched albumId
    await assertFails(
      mediaCol.doc("m_mismatch").set({
        userId: ALICE,
        albumId: "other_album",
        mediaType: "photo",
        mediaUrl: "https://example.com/p.jpg",
        createdAt: pastDate(2000),
        updatedAt: pastDate(2000),
      })
    );

    // Delete media and clear coverUrl back to empty string
    const batch2 = aliceDb.batch();
    batch2.delete(mediaCol.doc("m_photo_1"));
    batch2.update(albumRef, {
      mediaCount: 1,
      coverUrl: "",
      updatedAt: pastDate(1000),
    });
    await assertSucceeds(batch2.commit());
  });

  it("blocks cross-user access to another user's albums and media", async () => {
    const aliceDb = testEnv.authenticatedContext(ALICE).firestore();
    const bobDb = testEnv.authenticatedContext(BOB).firestore();
    const t0 = pastDate(10000);

    await assertSucceeds(
      aliceDb.collection("users").doc(ALICE).collection("albums").doc("private_1").set({
        userId: ALICE,
        title: "Koleksi Rahasia",
        categoryType: "product",
        mediaCount: 0,
        createdAt: t0,
        updatedAt: t0,
      })
    );

    await assertFails(
      bobDb.collection("users").doc(ALICE).collection("albums").get()
    );
    await assertFails(
      bobDb.collection("users").doc(ALICE).collection("albums").doc("private_1").get()
    );
    await assertFails(
      bobDb.collection("users").doc(ALICE).collection("albums").doc("private_1").delete()
    );
    await assertFails(
      bobDb
        .collection("users")
        .doc(ALICE)
        .collection("albums")
        .doc("private_1")
        .collection("media")
        .doc("hack_1")
        .set({
          userId: BOB,
          albumId: "private_1",
          mediaType: "photo",
          mediaUrl: "https://example.com/x.jpg",
          createdAt: t0,
          updatedAt: t0,
        })
    );
  });
});
