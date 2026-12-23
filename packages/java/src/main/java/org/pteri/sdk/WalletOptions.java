package org.pteri.sdk;

import java.util.Objects;

/** Optional settings for loading a seed phrase. */
public final class WalletOptions {
    String passphrase = "";
    int account;
    int index;

    /** BIP39 passphrase ("25th word"). A different one gives a completely different wallet. */
    public WalletOptions passphrase(String passphrase) {
        this.passphrase = Objects.requireNonNull(passphrase);
        return this;
    }

    /** Account number. Default 0. */
    public WalletOptions account(int account) {
        this.account = account;
        return this;
    }

    /** Address number. Default 0. */
    public WalletOptions index(int index) {
        this.index = index;
        return this;
    }
}
