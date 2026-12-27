package ua.obs.antifraud.domain.network;

import java.util.Arrays;
import java.util.regex.Pattern;
import ua.obs.antifraud.domain.InvalidValue;

/** A CIDR block. Parsed networks must be canonical: no host bits set below the prefix. */
public final class IpNetwork {
    private static final Pattern PREFIX = Pattern.compile("0|[1-9][0-9]{0,2}");
    private final byte[] base;
    private final int prefix;

    private IpNetwork(byte[] base, int prefix) {
        this.base = base;
        this.prefix = prefix;
    }

    public static IpNetwork parse(String value) {
        if (value == null) throw new InvalidValue("network");
        String[] parts = value.split("/", -1);
        if (parts.length != 2 || !PREFIX.matcher(parts[1]).matches()) throw new InvalidValue("network");
        IpAddress address;
        try {
            address = IpAddress.parse(parts[0]);
        } catch (InvalidValue ex) {
            throw new InvalidValue("network");
        }
        var network = of(address, Integer.parseInt(parts[1]));
        if (!Arrays.equals(network.base, address.bytes())) throw new InvalidValue("network");
        return network;
    }

    public static IpNetwork of(IpAddress address, int prefix) {
        byte[] bytes = address.bytes();
        if (prefix < 0 || prefix > bytes.length * 8) throw new InvalidValue("network");
        mask(bytes, prefix);
        return new IpNetwork(bytes, prefix);
    }

    public boolean contains(IpAddress address) {
        byte[] candidate = address.bytes();
        if (candidate.length != base.length) return false;
        mask(candidate, prefix);
        return Arrays.equals(base, candidate);
    }

    public int prefix() {
        return prefix;
    }

    public boolean isIpv4() {
        return base.length == 4;
    }

    private static void mask(byte[] bytes, int prefix) {
        for (int i = 0; i < bytes.length; i++) {
            int bits = Math.max(0, Math.min(8, prefix - i * 8));
            bytes[i] = (byte)(bytes[i] & (0xff << (8 - bits)));
        }
    }

    @Override public boolean equals(Object other) {
        return other instanceof IpNetwork network && prefix == network.prefix && Arrays.equals(base, network.base);
    }

    @Override public int hashCode() {
        return 31 * Arrays.hashCode(base) + prefix;
    }

    @Override public String toString() {
        return IpAddress.format(base) + "/" + prefix;
    }
}
