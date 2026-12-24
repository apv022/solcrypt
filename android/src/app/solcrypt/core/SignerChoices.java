package app.solcrypt.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Session-only choices. No entry authorizes a signature or bypasses presence. */
public final class SignerChoices {
    public static final class Choice {
        public final String client, operation, preferred;
        public final long until;
        private Choice(String client, String operation, String preferred, long until) {
            this.client = client;
            this.operation = operation;
            this.preferred = preferred;
            this.until = until;
        }
        public boolean denied() { return preferred == null; }
    }

    private final LinkedHashMap<String,Choice> choices = new LinkedHashMap<>();
    private long generation;

    public synchronized long generation() { return generation; }
    public synchronized void clear() { choices.clear(); generation++; }

    public synchronized void reset(Choice choice) {
        if (choices.remove(choice.client + "/" + choice.operation, choice)) generation++;
    }

    private void prune(long now) {
        java.util.Iterator<Choice> it = choices.values().iterator();
        while (it.hasNext()) if (it.next().until <= now) it.remove();
    }

    public synchronized List<Choice> all(long now) {
        prune(now);
        return new ArrayList<>(choices.values());
    }

    public synchronized Choice lookup(String client, String operation, long now) {
        prune(now);
        return choices.get(client + "/" + operation);
    }

    /** Both arguments come from verified Android caller and parsed method or event kind. */
    public synchronized void remember(String client, String operation, String preferred, long now) {
        prune(now);
        String id = client + "/" + operation;
        if (choices.size() >= 128 && !choices.containsKey(id)) choices.remove(choices.keySet().iterator().next());
        choices.put(id, new Choice(client, operation, preferred, now + 600000));
        generation++;
    }

    /** Display only. An external app cannot turn a permissions extra into a grant. */
    public static java.util.Set<String> requested(String requested) {
        if (requested == null || requested.length() > 4096) throw new SecurityException();
        java.util.List<Object> requests = Json.arr(Json.parse(requested, true));
        if (requests == null || requests.size() > 64) throw new SecurityException();
        java.util.Set<String> extras = new java.util.LinkedHashSet<>();
        for (Object item : requests) {
            Map<String,Object> r = Json.obj(item);
            if (r == null) throw new SecurityException();
            String type = Json.str(r, "type", "");
            if (!type.matches("[A-Za-z0-9_]{1,40}")) type = "unknown";
            extras.add(type + (r.get("kind") instanceof Long ? " kind " + r.get("kind") : ""));
        }
        return extras;
    }
}
