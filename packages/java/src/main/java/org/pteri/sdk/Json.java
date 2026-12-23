package org.pteri.sdk;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Minimal strict JSON, so the SDK does not force a JSON library on your app.
 * Reads exactly what JavaScript's JSON.parse accepts, and writes strings like JSON.stringify.
 */
final class Json {
    static final class ParseException extends Exception {
        private static final long serialVersionUID = 1L;

        ParseException(String message) {
            super(message);
        }
    }

    private static final Pattern NUMBER = Pattern.compile("-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?");
    private static final int MAX_DEPTH = 200;

    private final String text;
    private int at;

    private Json(String text) {
        this.text = text;
    }

    /** Map, List, String, Double, Boolean or null. */
    static Object parse(String text) throws ParseException {
        Json json = new Json(text);
        Object value = json.value(0);
        json.spaces();
        if (json.at != text.length()) throw json.error();
        return value;
    }

    private ParseException error() {
        return new ParseException("invalid JSON at position " + at);
    }

    private void spaces() {
        while (at < text.length() && " \t\n\r".indexOf(text.charAt(at)) >= 0) at++;
    }

    private boolean take(char c) {
        spaces();
        if (at >= text.length() || text.charAt(at) != c) return false;
        at++;
        return true;
    }

    private Object value(int depth) throws ParseException {
        if (depth > MAX_DEPTH) throw error();
        if (take('{')) return object(depth);
        if (take('[')) return array(depth);
        if (take('"')) return string();
        if (text.startsWith("true", at)) return literal(4, Boolean.TRUE);
        if (text.startsWith("false", at)) return literal(5, Boolean.FALSE);
        if (text.startsWith("null", at)) return literal(4, null);
        Matcher number = NUMBER.matcher(text).region(at, text.length());
        if (!number.lookingAt()) throw error();
        at = number.end();
        return Double.valueOf(number.group());
    }

    private Object literal(int length, Object value) {
        at += length;
        return value;
    }

    private Map<String, Object> object(int depth) throws ParseException {
        Map<String, Object> map = new LinkedHashMap<>();
        if (take('}')) return map;
        do {
            if (!take('"')) throw error();
            String key = string();
            if (!take(':')) throw error();
            map.put(key, value(depth + 1));
        } while (take(','));
        if (!take('}')) throw error();
        return map;
    }

    private List<Object> array(int depth) throws ParseException {
        List<Object> list = new ArrayList<>();
        if (take(']')) return list;
        do {
            list.add(value(depth + 1));
        } while (take(','));
        if (!take(']')) throw error();
        return list;
    }

    private String string() throws ParseException {
        StringBuilder sb = new StringBuilder();
        while (at < text.length()) {
            char c = text.charAt(at++);
            if (c == '"') return sb.toString();
            if (c < 0x20) throw error();
            if (c != '\\') {
                sb.append(c);
                continue;
            }
            if (at >= text.length()) throw error();
            char escape = text.charAt(at++);
            int simple = "\"\\/bfnrt".indexOf(escape);
            if (simple >= 0) sb.append("\"\\/\b\f\n\r\t".charAt(simple));
            else if (escape == 'u') sb.append(unicode());
            else throw error();
        }
        throw error();
    }

    private char unicode() throws ParseException {
        if (at + 4 > text.length()) throw error();
        int code = 0;
        for (int i = 0; i < 4; i++) {
            char c = text.charAt(at++);
            int digit = c < 128 ? Character.digit(c, 16) : -1;
            if (digit < 0) throw error();
            code = code << 4 | digit;
        }
        return (char) code;
    }

    /** String literal exactly as ECMAScript JSON.stringify writes it. */
    static String quote(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 2).append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            int simple = "\"\\\b\f\n\r\t".indexOf(c);
            if (simple >= 0) {
                sb.append('\\').append("\"\\bfnrt".charAt(simple));
            } else if (i + 1 < s.length() && Character.isSurrogatePair(c, s.charAt(i + 1))) {
                sb.append(c).append(s.charAt(++i));
            } else if (c < 0x20 || Character.isSurrogate(c)) {
                sb.append(String.format("\\u%04x", (int) c));
            } else {
                sb.append(c);
            }
        }
        return sb.append('"').toString();
    }
}
