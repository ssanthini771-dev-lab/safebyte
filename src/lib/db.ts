import { 
  collection, 
  addDoc, 
  getDocs, 
  query, 
  where, 
  orderBy, 
  deleteDoc, 
  doc,
  serverTimestamp
} from 'firebase/firestore';
import { db, auth } from './firebase';

export interface SavedRecord {
  id: string;
  userId: string;
  name: string;
  type: 'Text' | 'File Key' | 'Hash Signature';
  method: string;
  input: string;
  output: string;
  keyUsed?: string;
  createdAt: any;
}

export enum OperationType {
  CREATE = 'create',
  UPDATE = 'update',
  DELETE = 'delete',
  LIST = 'list',
  GET = 'get',
  WRITE = 'write',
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
  }
}

export function handleFirestoreError(error: unknown, operationType: OperationType, path: string | null): never {
  const errInfo: FirestoreErrorInfo = {
    error: error instanceof Error ? error.message : String(error),
    authInfo: {
      userId: auth.currentUser?.uid,
      email: auth.currentUser?.email,
      emailVerified: auth.currentUser?.emailVerified,
      isAnonymous: auth.currentUser?.isAnonymous,
      tenantId: auth.currentUser?.tenantId,
      providerInfo: auth.currentUser?.providerData?.map(provider => ({
        providerId: provider.providerId,
        email: provider.email,
      })) || []
    },
    operationType,
    path
  };
  console.error('Firestore Error: ', JSON.stringify(errInfo));
  throw new Error(JSON.stringify(errInfo));
}

/**
 * Save a new cryptographic record in the Firestore database
 */
export async function saveUserRecord(
  userId: string,
  record: {
    name: string;
    type: 'Text' | 'File Key' | 'Hash Signature';
    method: string;
    input: string;
    output: string;
    keyUsed?: string;
  }
) {
  try {
    const recordsCol = collection(db, 'vault');
    const docRef = await addDoc(recordsCol, {
      ...record,
      userId,
      createdAt: serverTimestamp()
    });
    return docRef.id;
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, 'vault');
  }
}

/**
 * Retrieves all saved records for a specific authenticated user ordered by creation time
 */
export async function getUserRecords(userId: string): Promise<SavedRecord[]> {
  try {
    const recordsCol = collection(db, 'vault');
    const q = query(
      recordsCol, 
      where('userId', '==', userId),
      orderBy('createdAt', 'desc')
    );
    const snapshot = await getDocs(q);
    
    return snapshot.docs.map(d => ({
      id: d.id,
      ...d.data()
    })) as SavedRecord[];
  } catch (error) {
    console.error("Error fetching from database, attempting fallback:", error);
    // If it is a permission error, block it immediately
    if (error instanceof Error && error.message.includes('permission')) {
      handleFirestoreError(error, OperationType.GET, 'vault');
    }
    
    // Fallback if index is building or not ready yet, return unordered
    try {
      const recordsCol = collection(db, 'vault');
      const q = query(recordsCol, where('userId', '==', userId));
      const snapshot = await getDocs(q);
      return snapshot.docs.map(d => ({
        id: d.id,
        ...d.data()
      })) as SavedRecord[];
    } catch (fallbackError) {
      handleFirestoreError(fallbackError, OperationType.GET, 'vault');
    }
  }
}

/**
 * Delete a saved cryptosheet node record from database
 */
export async function deleteUserRecord(docId: string) {
  try {
    const docRef = doc(db, 'vault', docId);
    await deleteDoc(docRef);
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, `vault/${docId}`);
  }
}
