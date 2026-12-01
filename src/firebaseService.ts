import { initializeApp } from 'firebase/app';
import {
  getAuth,
  GoogleAuthProvider,
  signInWithPopup,
  signOut,
  onAuthStateChanged,
  User
} from 'firebase/auth';
import {
  getFirestore,
  doc,
  getDoc,
  getDocFromServer,
  setDoc,
  updateDoc,
  deleteDoc,
  collection,
  query,
  where,
  onSnapshot,
  serverTimestamp,
  Unsubscribe
} from 'firebase/firestore';
import firebaseConfig from '../firebase-applet-config.json';

const app = initializeApp(firebaseConfig);
export const db = getFirestore(app, firebaseConfig.firestoreDatabaseId);
export const auth = getAuth(app);

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write'
}

export interface FirestoreErrorInfo {
  error: string;
  operationType: OperationType;
  path: string | null;
  authInfo: {
    userId?: string | null;
    email?: string | null;
    emailVerified?: boolean | null;
    isAnonymous?: boolean | null;
    tenantId?: string | null;
    providerInfo?: {
      providerId?: string | null;
      email?: string | null;
    }[];
  };
}

export function handleFirestoreError(
  error: unknown,
  operationType: OperationType,
  path: string | null
): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo:
        auth.currentUser?.providerData?.map((provider) => ({
          providerId: provider.providerId,
          email: provider.email
        })) || []
    },
    operationType,
    path
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

async function testConnection() {
  try {
    await getDocFromServer(doc(db, 'test', 'connection'));
  } catch (error) {
    if (error instanceof Error && error.message.includes('the client is offline')) {
      console.error('Please check your Firebase configuration.');
    }
  }
}
testConnection();

export interface CloudUserProfile {
  uid: string;
  email: string;
  displayName: string;
  photoURL: string;
  linkCode: string;
}

export interface CloudCategory {
  id: string;
  ownerUid: string;
  name: string;
  color: string;
  icon: string;
}

export interface CloudAccountLink {
  id: string;
  uid1: string;
  uid2: string;
  participants: string[];
  requesterUid: string;
  requesterName: string;
  requesterEmail: string;
  recipientUid: string;
  recipientName: string;
  recipientEmail: string;
  status: 'pending' | 'accepted';
}

export interface CloudVaultFile {
  id: string;
  ownerUid: string;
  ownerName: string;
  ownerEmail: string;
  name: string;
  originalName: string;
  extension: string;
  categories: string[];
  size: number;
  mimeType: string;
  chunkCount: number;
  date: string;
  timestamp: number;
  shareScope: 'private' | 'linked' | 'selected';
  sharedWithUids: string[];
  isSample: boolean;
}

export interface CloudStateSnapshot {
  authReady: boolean;
  ownedLoaded: boolean;
  sharedLoaded: boolean;
  user: CloudUserProfile | null;
  categories: CloudCategory[];
  links: CloudAccountLink[];
  ownedFiles: CloudVaultFile[];
  sharedFiles: CloudVaultFile[];
}

const MAX_CLOUD_FILE_BYTES = 4.5 * 1024 * 1024;
const RAW_CHUNK_BYTES = 450 * 1024; // ~600KB base64 per chunk (< 700KB limit)

function fallbackSha256Hex(ascii: string): string {
  const rightRotate = (value: number, amount: number) => (value >>> amount) | (value << (32 - amount));
  const maxWord = 2 ** 32;
  const words: number[] = [];
  const asciiBitLength = ascii.length * 8;
  const hash: number[] = [];
  const k: number[] = [];
  let primeCounter = 0;

  const isComposite: Record<number, boolean> = {};
  for (let candidate = 2; primeCounter < 64; candidate++) {
    if (!isComposite[candidate]) {
      for (let i = 0; i < 313; i += candidate) isComposite[i] = true;
      hash[primeCounter] = (Math.pow(candidate, 0.5) * maxWord) | 0;
      k[primeCounter++] = (Math.pow(candidate, 1 / 3) * maxWord) | 0;
    }
  }

  ascii += '\x80';
  while ((ascii.length % 64) - 56) ascii += '\x00';
  for (let i = 0; i < ascii.length; i++) {
    const j = ascii.charCodeAt(i);
    words[i >> 2] |= j << (((3 - i) % 4) * 8);
  }
  words[words.length] = (asciiBitLength / maxWord) | 0;
  words[words.length] = asciiBitLength;

  for (let j = 0; j < words.length; ) {
    const w = words.slice(j, (j += 16));
    const oldHash = hash.slice(0);
    for (let i = 0; i < 64; i++) {
      const w15 = w[i - 15];
      const w2 = w[i - 2];
      const a = hash[0];
      const e = hash[4];
      const temp1 =
        hash[7] +
        (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
        ((e & hash[5]) ^ (~e & hash[6])) +
        k[i] +
        (w[i] =
          i < 16
            ? w[i]
            : (w[i - 16] +
                (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) +
                w[i - 7] +
                (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) |
              0);
      const temp2 =
        (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
        ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));

      hash.unshift((temp1 + temp2) | 0);
      hash[4] = (hash[4] + temp1) | 0;
      hash.pop();
    }
    for (let i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
  }

  let result = '';
  for (let i = 0; i < 8; i++) {
    for (let j = 3; j >= 0; j--) {
      const b = (hash[i] >> (j * 8)) & 255;
      result += (b < 16 ? '0' : '') + b.toString(16);
    }
  }
  return result;
}

async function sha256Hex(text: string): Promise<string> {
  const normalized = text.trim().toLowerCase();
  const bytes = new TextEncoder().encode(normalized);
  if (globalThis.crypto && globalThis.crypto.subtle) {
    const hashBuf = await globalThis.crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(hashBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  let utf8Binary = '';
  for (let i = 0; i < bytes.length; i++) {
    utf8Binary += String.fromCharCode(bytes[i]);
  }
  return fallbackSha256Hex(utf8Binary);
}

function generateLinkCode(): string {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let suffix = '';
  for (let i = 0; i < 6; i++) {
    suffix += chars[Math.floor(Math.random() * chars.length)];
  }
  return `DV-${suffix}`;
}

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

function base64ToUint8(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

let stateListener: ((snapshot: CloudStateSnapshot) => void) | null = null;
let unsubs: Unsubscribe[] = [];
let currentState: CloudStateSnapshot = {
  authReady: false,
  ownedLoaded: false,
  sharedLoaded: false,
  user: null,
  categories: [],
  links: [],
  ownedFiles: [],
  sharedFiles: []
};

function emitState() {
  if (stateListener) {
    stateListener({ ...currentState });
  }
}

function clearSubscriptions() {
  unsubs.forEach((fn) => fn());
  unsubs = [];
}

async function ensureUserProfile(user: User): Promise<CloudUserProfile> {
  const uid = user.uid;
  const email = (user.email || '').slice(0, 120);
  const displayName = (user.displayName || email.split('@')[0] || '사용자').slice(0, 80);
  const photoURL = (user.photoURL || '').slice(0, 500);
  const profilePath = `userProfiles/${uid}`;

  try {
    const profileRef = doc(db, 'userProfiles', uid);
    const snap = await getDoc(profileRef);
    let linkCode = '';

    if (!snap.exists()) {
      linkCode = generateLinkCode();
      await setDoc(profileRef, {
        uid,
        email,
        displayName,
        photoURL,
        linkCode,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp()
      });
    } else {
      const existing = snap.data();
      linkCode = existing.linkCode || generateLinkCode();
      if (
        existing.email !== email ||
        existing.displayName !== displayName ||
        existing.photoURL !== photoURL ||
        !existing.linkCode
      ) {
        await updateDoc(profileRef, {
          email,
          displayName,
          photoURL,
          linkCode,
          updatedAt: serverTimestamp()
        });
      }
    }

    // Ensure invite linkCode lookup doc exists (no email PII)
    const linkCodeRef = doc(db, 'linkCodes', linkCode);
    try {
      const codeSnap = await getDoc(linkCodeRef);
      if (!codeSnap.exists()) {
        await setDoc(linkCodeRef, {
          ownerUid: uid,
          ownerName: displayName,
          linkCode,
          createdAt: serverTimestamp()
        });
      } else if (codeSnap.data().ownerName !== displayName) {
        await updateDoc(linkCodeRef, { ownerName: displayName });
      }
    } catch (e) {
      handleFirestoreError(e, OperationType.WRITE, `linkCodes/${linkCode}`);
    }

    // Ensure SHA-256 email hash lookup doc exists (no raw email stored)
    if (email) {
      const emailHash = await sha256Hex(email);
      const dirRef = doc(db, 'emailDirectory', emailHash);
      try {
        const dirSnap = await getDoc(dirRef);
        if (!dirSnap.exists()) {
          await setDoc(dirRef, {
            uid,
            displayName,
            linkCode,
            createdAt: serverTimestamp()
          });
        } else if (
          dirSnap.data().displayName !== displayName ||
          dirSnap.data().linkCode !== linkCode
        ) {
          await updateDoc(dirRef, { displayName, linkCode });
        }
      } catch (e) {
        handleFirestoreError(e, OperationType.WRITE, `emailDirectory/${emailHash}`);
      }
    }

    return { uid, email, displayName, photoURL, linkCode };
  } catch (e) {
    handleFirestoreError(e, OperationType.WRITE, profilePath);
  }
}

async function syncLinkedFilesWithAcceptedPartners() {
  if (!currentState.user) return;
  const uid = currentState.user.uid;
  const acceptedPartnerUids = currentState.links
    .filter((l) => l.status === 'accepted')
    .map((l) => (l.uid1 === uid ? l.uid2 : l.uid1))
    .slice(0, 20);

  const sortedPartners = [...acceptedPartnerUids].sort();

  for (const file of currentState.ownedFiles) {
    if (file.shareScope === 'linked') {
      const currentShared = [...(file.sharedWithUids || [])].sort();
      const same =
        currentShared.length === sortedPartners.length &&
        currentShared.every((v, idx) => v === sortedPartners[idx]);

      if (!same) {
        const path = `vaultFiles/${file.id}`;
        try {
          await updateDoc(doc(db, 'vaultFiles', file.id), {
            shareScope: 'linked',
            sharedWithUids: acceptedPartnerUids,
            updatedAt: serverTimestamp()
          });
        } catch (e) {
          handleFirestoreError(e, OperationType.UPDATE, path);
        }
      }
    }
  }
}

function startUserSubscriptions(uid: string) {
  clearSubscriptions();

  let linksLoaded = false;
  let rawSharedFiles: CloudVaultFile[] = [];

  const recomputeSharedFiles = () => {
    const acceptedPartnerSet = new Set(
      currentState.links
        .filter((l) => l.status === 'accepted')
        .map((l) => (l.uid1 === uid ? l.uid2 : l.uid1))
    );
    currentState.sharedFiles = rawSharedFiles.filter(
      (f) =>
        f.ownerUid !== uid &&
        f.shareScope !== 'private' &&
        (!linksLoaded || acceptedPartnerSet.has(f.ownerUid))
    );
  };

  // 1. User's private custom categories
  const catPath = `users/${uid}/categories`;
  unsubs.push(
    onSnapshot(
      collection(db, 'users', uid, 'categories'),
      (snap) => {
        currentState.categories = snap.docs.map((d) => d.data() as CloudCategory);
        emitState();
      },
      (err) => handleFirestoreError(err, OperationType.LIST, catPath)
    )
  );

  // 2. User's account links (pending & accepted)
  const linksPath = 'accountLinks';
  unsubs.push(
    onSnapshot(
      query(collection(db, 'accountLinks'), where('participants', 'array-contains', uid)),
      (snap) => {
        linksLoaded = true;
        currentState.links = snap.docs.map((d) => ({
          id: d.id,
          ...(d.data() as Omit<CloudAccountLink, 'id'>)
        }));
        recomputeSharedFiles();
        emitState();
        syncLinkedFilesWithAcceptedPartners().catch((e) => console.warn(e));
      },
      (err) => handleFirestoreError(err, OperationType.LIST, linksPath)
    )
  );

  // 3. Owned files
  const filesPath = 'vaultFiles';
  unsubs.push(
    onSnapshot(
      query(collection(db, 'vaultFiles'), where('ownerUid', '==', uid)),
      (snap) => {
        currentState.ownedLoaded = true;
        currentState.ownedFiles = snap.docs.map((d) => d.data() as CloudVaultFile);
        emitState();
      },
      (err) => handleFirestoreError(err, OperationType.LIST, filesPath)
    )
  );

  // 4. Files shared with this user by linked accounts
  unsubs.push(
    onSnapshot(
      query(collection(db, 'vaultFiles'), where('sharedWithUids', 'array-contains', uid)),
      (snap) => {
        currentState.sharedLoaded = true;
        rawSharedFiles = snap.docs.map((d) => d.data() as CloudVaultFile);
        recomputeSharedFiles();
        emitState();
      },
      (err) => handleFirestoreError(err, OperationType.LIST, filesPath)
    )
  );
}

onAuthStateChanged(auth, async (user) => {
  if (!user) {
    clearSubscriptions();
    currentState = {
      authReady: true,
      ownedLoaded: false,
      sharedLoaded: false,
      user: null,
      categories: [],
      links: [],
      ownedFiles: [],
      sharedFiles: []
    };
    emitState();
    return;
  }

  try {
    const profile = await ensureUserProfile(user);
    currentState = {
      authReady: true,
      ownedLoaded: false,
      sharedLoaded: false,
      user: profile,
      categories: [],
      links: [],
      ownedFiles: [],
      sharedFiles: []
    };
    emitState();
    startUserSubscriptions(user.uid);
  } catch (err) {
    console.error('Failed to initialize signed-in user:', err);
    currentState.authReady = true;
    emitState();
  }
});

export const DocVaultCloud = {
  subscribe(listener: (snapshot: CloudStateSnapshot) => void) {
    stateListener = listener;
    emitState();
  },

  async loginWithGoogle() {
    const provider = new GoogleAuthProvider();
    provider.setCustomParameters({ prompt: 'select_account' });
    await signInWithPopup(auth, provider);
  },

  async logout() {
    clearSubscriptions();
    await signOut(auth);
  },

  async saveCustomCategory(cat: Omit<CloudCategory, 'ownerUid'>) {
    const user = auth.currentUser;
    if (!user) throw new Error('로그인이 필요합니다.');
    const path = `users/${user.uid}/categories/${cat.id}`;
    try {
      await setDoc(doc(db, 'users', user.uid, 'categories', cat.id), {
        id: cat.id,
        ownerUid: user.uid,
        name: cat.name.slice(0, 30),
        color: cat.color,
        icon: cat.icon.slice(0, 40),
        createdAt: serverTimestamp()
      });
    } catch (e) {
      handleFirestoreError(e, OperationType.CREATE, path);
    }
  },

  async deleteCustomCategory(catId: string) {
    const user = auth.currentUser;
    if (!user) throw new Error('로그인이 필요합니다.');
    const path = `users/${user.uid}/categories/${catId}`;
    try {
      await deleteDoc(doc(db, 'users', user.uid, 'categories', catId));
    } catch (e) {
      handleFirestoreError(e, OperationType.DELETE, path);
    }
  },

  async sendLinkRequest(rawIdentifier: string) {
    const me = currentState.user;
    if (!me) throw new Error('로그인이 필요합니다.');

    const trimmed = rawIdentifier.trim();
    if (!trimmed) throw new Error('상대방 이메일 또는 연동 코드를 입력해 주세요.');

    let targetUid = '';
    let targetName = '';
    let targetEmailLabel = '';

    if (trimmed.includes('@')) {
      const normalizedEmail = trimmed.toLowerCase();
      if (normalizedEmail === me.email.toLowerCase()) {
        throw new Error('본인 계정과는 연동할 수 없습니다.');
      }
      const hash = await sha256Hex(normalizedEmail);
      const path = `emailDirectory/${hash}`;
      try {
        const snap = await getDoc(doc(db, 'emailDirectory', hash));
        if (!snap.exists()) {
          throw new Error('해당 이메일로 가입된 계정을 찾을 수 없습니다. (상대방이 최소 1회 로그인해야 검색됩니다)');
        }
        const data = snap.data();
        targetUid = data.uid;
        targetName = data.displayName || normalizedEmail.split('@')[0];
        targetEmailLabel = normalizedEmail.slice(0, 120);
      } catch (e) {
        if (e instanceof Error && !e.message.includes('permission')) throw e;
        handleFirestoreError(e, OperationType.GET, path);
      }
    } else {
      const code = trimmed.toUpperCase();
      if (!/^[A-Z0-9\-]{6,16}$/.test(code)) {
        throw new Error('올바른 이메일 주소 또는 연동 코드(예: DV-XXXXXX)를 입력해 주세요.');
      }
      if (code === me.linkCode) {
        throw new Error('본인 계정의 연동 코드는 입력할 수 없습니다.');
      }
      const path = `linkCodes/${code}`;
      try {
        const snap = await getDoc(doc(db, 'linkCodes', code));
        if (!snap.exists()) {
          throw new Error('존재하지 않는 연동 코드입니다. 코드를 다시 확인해 주세요.');
        }
        const data = snap.data();
        targetUid = data.ownerUid;
        targetName = data.ownerName || '연동 사용자';
        targetEmailLabel = `연동코드 (${code})`;
      } catch (e) {
        if (e instanceof Error && !e.message.includes('permission')) throw e;
        handleFirestoreError(e, OperationType.GET, path);
      }
    }

    if (targetUid === me.uid) {
      throw new Error('본인 계정과는 연동할 수 없습니다.');
    }

    const uid1 = me.uid < targetUid ? me.uid : targetUid;
    const uid2 = me.uid < targetUid ? targetUid : me.uid;
    const linkId = `${uid1}_${uid2}`;
    const linkPath = `accountLinks/${linkId}`;

    try {
      const existingSnap = await getDoc(doc(db, 'accountLinks', linkId));
      if (existingSnap.exists()) {
        const d = existingSnap.data();
        if (d.status === 'accepted') {
          throw new Error('이미 연동되어 있는 계정입니다.');
        }
        if (d.requesterUid === me.uid) {
          throw new Error('이미 연동 요청을 보냈습니다. 상대방의 수락을 기다리는 중입니다.');
        }
        // Recipient had already sent us a request — accept it!
        await updateDoc(doc(db, 'accountLinks', linkId), {
          status: 'accepted',
          updatedAt: serverTimestamp()
        });
        return { acceptedImmediately: true, targetName };
      }

      await setDoc(doc(db, 'accountLinks', linkId), {
        uid1,
        uid2,
        participants: [uid1, uid2],
        requesterUid: me.uid,
        requesterName: me.displayName,
        requesterEmail: me.email,
        recipientUid: targetUid,
        recipientName: targetName.slice(0, 80),
        recipientEmail: targetEmailLabel.slice(0, 120),
        status: 'pending',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp()
      });
      return { acceptedImmediately: false, targetName };
    } catch (e) {
      if (e instanceof Error && !e.message.includes('Missing or insufficient permissions')) {
        throw e;
      }
      handleFirestoreError(e, OperationType.WRITE, linkPath);
    }
  },

  async acceptLinkRequest(linkId: string) {
    const path = `accountLinks/${linkId}`;
    try {
      await updateDoc(doc(db, 'accountLinks', linkId), {
        status: 'accepted',
        updatedAt: serverTimestamp()
      });
    } catch (e) {
      handleFirestoreError(e, OperationType.UPDATE, path);
    }
  },

  async removeLink(linkId: string, partnerUid: string) {
    // First remove partnerUid from any owned files' sharedWithUids for immediate client-side consistency
    for (const file of currentState.ownedFiles) {
      if ((file.sharedWithUids || []).includes(partnerUid)) {
        const nextUids = file.sharedWithUids.filter((u) => u !== partnerUid);
        const nextScope =
          file.shareScope === 'selected' && nextUids.length === 0 ? 'private' : file.shareScope;
        try {
          await updateDoc(doc(db, 'vaultFiles', file.id), {
            shareScope: nextScope,
            sharedWithUids: nextUids,
            updatedAt: serverTimestamp()
          });
        } catch (e) {
          handleFirestoreError(e, OperationType.UPDATE, `vaultFiles/${file.id}`);
        }
      }
    }

    const path = `accountLinks/${linkId}`;
    try {
      await deleteDoc(doc(db, 'accountLinks', linkId));
    } catch (e) {
      handleFirestoreError(e, OperationType.DELETE, path);
    }
  },

  async uploadFileToCloud(
    fileMeta: {
      id: string;
      name: string;
      originalName?: string;
      extension: string;
      categories: string[];
      size: number;
      date: string;
      timestamp: number;
      shareScope?: 'private' | 'linked' | 'selected';
      sharedWithUids?: string[];
      isSample?: boolean;
    },
    blob: Blob
  ) {
    const me = currentState.user;
    if (!me) throw new Error('로그인이 필요합니다.');
    if (blob.size > MAX_CLOUD_FILE_BYTES) {
      throw new Error('클라우드 보안 동기화는 파일당 최대 4.5MB까지 지원합니다.');
    }

    const buf = await blob.arrayBuffer();
    const bytes = new Uint8Array(buf);
    const chunks: string[] = [];
    for (let offset = 0; offset < bytes.length; offset += RAW_CHUNK_BYTES) {
      const slice = bytes.subarray(offset, offset + RAW_CHUNK_BYTES);
      chunks.push(uint8ToBase64(slice));
    }

    const shareScope = fileMeta.shareScope || 'private';
    let sharedWithUids: string[] = [];
    if (shareScope === 'linked') {
      sharedWithUids = currentState.links
        .filter((l) => l.status === 'accepted')
        .map((l) => (l.uid1 === me.uid ? l.uid2 : l.uid1))
        .slice(0, 20);
    } else if (shareScope === 'selected') {
      sharedWithUids = (fileMeta.sharedWithUids || []).slice(0, 20);
    }

    const mimeType = (blob.type || 'application/octet-stream').slice(0, 120);
    const filePath = `vaultFiles/${fileMeta.id}`;
    try {
      // Create parent doc with chunkCount: 0 first so other logged-in clients never try to read unfinished chunks
      await setDoc(doc(db, 'vaultFiles', fileMeta.id), {
        id: fileMeta.id,
        ownerUid: me.uid,
        ownerName: me.displayName,
        ownerEmail: me.email,
        name: fileMeta.name.slice(0, 255),
        originalName: (fileMeta.originalName || '').slice(0, 255),
        extension: (fileMeta.extension || 'file').slice(0, 20),
        categories: fileMeta.categories.slice(0, 15),
        size: fileMeta.size,
        mimeType,
        chunkCount: 0,
        date: fileMeta.date.slice(0, 32),
        timestamp: fileMeta.timestamp,
        shareScope,
        sharedWithUids,
        isSample: Boolean(fileMeta.isSample),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp()
      });
    } catch (e) {
      handleFirestoreError(e, OperationType.CREATE, filePath);
    }

    const uploadedChunkIndices: number[] = [];
    try {
      await Promise.all(
        chunks.map(async (chunkData, i) => {
          if (!chunkData) return;
          const chunkPath = `vaultFiles/${fileMeta.id}/chunks/${i}`;
          try {
            await setDoc(doc(db, 'vaultFiles', fileMeta.id, 'chunks', String(i)), {
              ownerUid: me.uid,
              index: i,
              data: chunkData
            });
            uploadedChunkIndices.push(i);
          } catch (e) {
            handleFirestoreError(e, OperationType.CREATE, chunkPath);
          }
        })
      );

      if (chunks.length > 0) {
        await updateDoc(doc(db, 'vaultFiles', fileMeta.id), {
          chunkCount: chunks.length,
          size: fileMeta.size,
          mimeType,
          updatedAt: serverTimestamp()
        });
      }
    } catch (err) {
      // Roll back partial upload so broken entries don't appear on other sessions
      await Promise.all(
        uploadedChunkIndices.map((idx) =>
          deleteDoc(doc(db, 'vaultFiles', fileMeta.id, 'chunks', String(idx))).catch(() => {})
        )
      );
      await deleteDoc(doc(db, 'vaultFiles', fileMeta.id)).catch(() => {});
      throw err;
    }
  },

  async waitForCloudFileReady(fileId: string, timeoutMs = 15000): Promise<CloudVaultFile | null> {
    const started = Date.now();
    while (Date.now() - started < timeoutMs) {
      const inState =
        currentState.ownedFiles.find((f) => f.id === fileId) ||
        currentState.sharedFiles.find((f) => f.id === fileId);
      if (inState && ((inState.chunkCount || 0) > 0 || inState.size === 0)) {
        return inState;
      }
      try {
        const snap = await getDoc(doc(db, 'vaultFiles', fileId));
        if (snap.exists()) {
          const data = snap.data() as CloudVaultFile;
          if ((data.chunkCount || 0) > 0 || data.size === 0) {
            return data;
          }
        } else {
          return null;
        }
      } catch {
        // Ignore transient errors during polling
      }
      await new Promise((r) => setTimeout(r, 450));
    }
    return null;
  },

  async fetchFileBlobFromCloud(fileMeta: CloudVaultFile): Promise<Blob> {
    const count = fileMeta.chunkCount || 0;
    if (count === 0) {
      return new Blob([], { type: fileMeta.mimeType || 'application/octet-stream' });
    }

    const parts = await Promise.all(
      Array.from({ length: count }, async (_, i) => {
        const chunkPath = `vaultFiles/${fileMeta.id}/chunks/${i}`;
        try {
          const snap = await getDoc(doc(db, 'vaultFiles', fileMeta.id, 'chunks', String(i)));
          if (!snap.exists()) {
            throw new Error(`파일 데이터(${i + 1}/${count})가 아직 동기화 중입니다.`);
          }
          const b64 = snap.data().data as string;
          if (!b64) {
            throw new Error(`파일 데이터(${i + 1}/${count})를 읽을 수 없습니다.`);
          }
          const u8 = base64ToUint8(b64);
          return u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength) as ArrayBuffer;
        } catch (e) {
          if (e instanceof Error && e.message.includes('파일 데이터(')) throw e;
          handleFirestoreError(e, OperationType.GET, chunkPath);
        }
      })
    );

    return new Blob(parts, { type: fileMeta.mimeType || 'application/octet-stream' });
  },

  async updateFileMetadata(
    fileId: string,
    updates: { name: string; originalName: string; categories: string[] }
  ) {
    const path = `vaultFiles/${fileId}`;
    try {
      await updateDoc(doc(db, 'vaultFiles', fileId), {
        name: updates.name.slice(0, 255),
        originalName: (updates.originalName || '').slice(0, 255),
        categories: updates.categories.slice(0, 15),
        updatedAt: serverTimestamp()
      });
    } catch (e) {
      handleFirestoreError(e, OperationType.UPDATE, path);
    }
  },

  async updateFileSharing(
    fileId: string,
    shareScope: 'private' | 'linked' | 'selected',
    selectedUids: string[] = []
  ) {
    const me = currentState.user;
    if (!me) throw new Error('로그인이 필요합니다.');

    let sharedWithUids: string[] = [];
    if (shareScope === 'linked') {
      sharedWithUids = currentState.links
        .filter((l) => l.status === 'accepted')
        .map((l) => (l.uid1 === me.uid ? l.uid2 : l.uid1))
        .slice(0, 20);
    } else if (shareScope === 'selected') {
      sharedWithUids = selectedUids.slice(0, 20);
    }

    const path = `vaultFiles/${fileId}`;
    try {
      await updateDoc(doc(db, 'vaultFiles', fileId), {
        shareScope,
        sharedWithUids,
        updatedAt: serverTimestamp()
      });
    } catch (e) {
      handleFirestoreError(e, OperationType.UPDATE, path);
    }
  },

  async deleteFileFromCloud(fileId: string, chunkCount: number) {
    for (let i = 0; i < chunkCount; i++) {
      const chunkPath = `vaultFiles/${fileId}/chunks/${i}`;
      try {
        await deleteDoc(doc(db, 'vaultFiles', fileId, 'chunks', String(i)));
      } catch (e) {
        handleFirestoreError(e, OperationType.DELETE, chunkPath);
      }
    }

    const filePath = `vaultFiles/${fileId}`;
    try {
      await deleteDoc(doc(db, 'vaultFiles', fileId));
    } catch (e) {
      handleFirestoreError(e, OperationType.DELETE, filePath);
    }
  }
};

declare global {
  interface Window {
    DocVaultCloud?: typeof DocVaultCloud;
    __docVaultCloudReady?: boolean;
  }
}

window.DocVaultCloud = DocVaultCloud;
window.__docVaultCloudReady = true;
window.dispatchEvent(new CustomEvent('docvault-cloud-ready'));
