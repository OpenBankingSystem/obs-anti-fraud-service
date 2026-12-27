package ua.obs.antifraud.domain.network;

import java.net.InetAddress;
import java.util.Arrays;
import java.util.regex.Pattern;
import ua.obs.antifraud.domain.InvalidValue;

/**
 * A literal IPv4 or IPv6 address. Names, ports, zones, brackets, address lists and IPv4-mapped IPv6 are
 * rejected: the trusted gateway normalizes mapped addresses to IPv4 so CIDR rules and counters cannot be split.
 */
public final class IpAddress {
    private static final Pattern DECIMAL_OCTET = Pattern.compile("0|[1-9][0-9]{0,2}");
    private static final Pattern IPV6_LITERAL = Pattern.compile("[0-9a-fA-F:]+");
    private final byte[] bytes;

    IpAddress(byte[] bytes) {
        this.bytes = bytes;
    }

    public static IpAddress parse(String value) {
        if (value == null || value.isEmpty() || value.length() > 45) throw new InvalidValue("IP address");
        return value.indexOf(':') < 0 ? ipv4(value) : ipv6(value);
    }

    private static IpAddress ipv4(String value) {
        String[] octets = value.split("\\.", -1);
        if (octets.length != 4) throw new InvalidValue("IP address");
        byte[] bytes = new byte[4];
        for (int i = 0; i < 4; i++) {
            if (!DECIMAL_OCTET.matcher(octets[i]).matches()) throw new InvalidValue("IP address");
            int octet = Integer.parseInt(octets[i]);
            if (octet > 255) throw new InvalidValue("IP address");
            bytes[i] = (byte)octet;
        }
        return new IpAddress(bytes);
    }

    private static IpAddress ipv6(String value) {
        if (!IPV6_LITERAL.matcher(value).matches()) throw new InvalidValue("IP address");
        byte[] bytes;
        try {
            bytes = InetAddress.ofLiteral(value).getAddress();
        } catch (IllegalArgumentException ex) {
            throw new InvalidValue("IP address");
        }
        // The JDK turns IPv4-mapped literals into 4-byte addresses; those are rejected here.
        if (bytes.length != 16) throw new InvalidValue("IP address");
        return new IpAddress(bytes);
    }

    public boolean isIpv4() {
        return bytes.length == 4;
    }

    byte[] bytes() {
        return bytes.clone();
    }

    /** Unspecified, multicast and limited-broadcast addresses can never be the peer of a client connection. */
    public boolean canOriginateConnections() {
        if (isIpv4()) {
            int first = bytes[0] & 0xff;
            boolean unspecified = Arrays.equals(bytes, new byte[4]);
            boolean broadcast = Arrays.equals(bytes, new byte[] {-1, -1, -1, -1});
            return !unspecified && !broadcast && (first & 0xf0) != 0xe0;
        }
        return !Arrays.equals(bytes, new byte[16]) && (bytes[0] & 0xff) != 0xff;
    }

    /**
     * The unit that network velocity counts. An IPv4 address is one subscriber or NAT; an IPv6 subscriber
     * normally holds at least a /64 and can rotate freely inside it, so per-address IPv6 limits are no limit.
     */
    public IpNetwork velocityNetwork() {
        return IpNetwork.of(this, isIpv4() ? 32 : 64);
    }

    @Override public boolean equals(Object other) {
        return other instanceof IpAddress address && Arrays.equals(bytes, address.bytes);
    }

    @Override public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    /** Dotted decimal, or RFC 5952 IPv6 text: the same form PostgreSQL prints. */
    @Override public String toString() {
        return format(bytes);
    }

    static String format(byte[] bytes) {
        if (bytes.length == 4) {
            return (bytes[0] & 0xff) + "." + (bytes[1] & 0xff) + "." + (bytes[2] & 0xff) + "." + (bytes[3] & 0xff);
        }
        int[] groups = new int[8];
        for (int i = 0; i < 8; i++) groups[i] = ((bytes[2 * i] & 0xff) << 8) | (bytes[2 * i + 1] & 0xff);
        int zerosStart = -1;
        int zerosLength = 1;
        for (int i = 0; i < 8; ) {
            if (groups[i] != 0) {
                i++;
                continue;
            }
            int end = i;
            while (end < 8 && groups[end] == 0) end++;
            if (end - i > zerosLength) {
                zerosStart = i;
                zerosLength = end - i;
            }
            i = end;
        }
        var text = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == zerosStart) {
                text.append("::");
                i += zerosLength - 1;
                continue;
            }
            if (!text.isEmpty() && text.charAt(text.length() - 1) != ':') text.append(':');
            text.append(Integer.toHexString(groups[i]));
        }
        return text.toString();
    }
}
