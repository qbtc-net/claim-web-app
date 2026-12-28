/** A wallet the page can sign with directly. sign returns a base64 BIP-137 signature. */
export interface SigningWallet {
  name: string;
  /** Addresses the wallet offered, with an optional label (derivation path, purpose). */
  addresses: { address: string; label?: string; balance?: number }[];
  sign(address: string, message: string): Promise<string>;
  /** Text shown while the user confirms on the wallet. */
  confirmHint: string;
}
