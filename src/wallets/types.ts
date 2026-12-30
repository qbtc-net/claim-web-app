/** A wallet the page can sign with directly. sign returns a base64 BIP-137 signature. */
export interface SigningWallet {
  name: string;
  /** Addresses the wallet offered, with an optional label (derivation path, purpose). */
  addresses: { address: string; label?: string; balance?: number }[];
  sign(address: string, message: string): Promise<string>;
  /**
   * For a wallet that also holds qbtc: its qbtc address, read without asking
   * the user. Undefined when the connected vault has none.
   */
  qbtcAddress?(): Promise<string | undefined>;
  /** Ends the wallet's connection to this site, so that connecting again lets the user choose another account. */
  disconnect?(): Promise<void>;
  /** Text shown while the user confirms on the wallet. */
  confirmHint: string;
}
