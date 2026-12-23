import java.util.HashMap;
import java.util.Map;
import java.util.HashSet;
import java.util.Set;

public class EdgePolicy {

    private static final class TokenInfo {
        final String userId;
        final String role;

        TokenInfo(String userId, String role) {
            this.userId = userId;
            this.role = role;
        }
    }

    private static final class TokenBucket {
        double tokens;
        long lastMs;

        TokenBucket(double tokens, long lastMs) {
            this.tokens = tokens;
            this.lastMs = lastMs;
        }
    }

    private int bucketCapacity = 5;
    private double refillPerSec = 1.0;
    private final Map<String, TokenInfo> tokens = new HashMap<>();
    private final Map<String, TokenBucket> buckets = new HashMap<>();

    public void configureBucket(int capacity, double refillPerSec) {
        this.bucketCapacity = capacity;
        this.refillPerSec = refillPerSec;
    }

    public void registerToken(String token, String userId, String role) {
        tokens.put(token, new TokenInfo(userId, role));
    }

    /*
     * TODO (Stage 1): Per-IP token-bucket rate limiter.
     * - Look up 'ip' in 'buckets'. If absent, create a new TokenBucket starting
     *   full (tokens = bucketCapacity, lastMs = nowMs).
     * - Otherwise, compute elapsedSec = Math.max(0.0, (nowMs - lastMs) / 1000.0),
     *   refill tokens up to bucketCapacity, and update lastMs = nowMs.
     * - If tokens >= 1.0, consume 1.0 token and return true; else return false.
     */
    public boolean allowRateLimit(String ip, long nowMs) {
    	TokenBucket newBucket = buckets.get(ip);
    	if(newBucket == null) {
    		newBucket = new TokenBucket(bucketCapacity, nowMs);
    		buckets.put(ip, newBucket);
    	}else {
    		double elapsedSec = Math.max(0.0, (nowMs - newBucket.lastMs) / 1000.0);
    		newBucket.tokens = Math.min(bucketCapacity, newBucket.tokens + elapsedSec * refillPerSec);
    		newBucket.lastMs = nowMs;
    	}
    	
    	if(newBucket.tokens >= 1.0) {
    		newBucket.tokens -= 1.0;
    		return true;
    	}
        return false;
    }

    /*
     * TODO (Stage 2): Authentication and BOLA ownership check.
     * - Return "UNAUTHENTICATED" if token is null, "-", or not in 'tokens'.
     * - Parse path segments after leading '/'. Valid routes start with "users"
     *   or "orders" and have a non-empty second segment (<owner>). Otherwise
     *   return "UNKNOWN_ROUTE".
     * - Fail closed: return "BOLA_FORBIDDEN" unless info.role.equals("admin")
     *   or info.userId.equals(owner).
     * - Return "OK" when authorized.
     */
    public String checkAuthAndBola(String token, String path) {
    	if(token == null || token.equals("-") || !tokens.containsKey(token)) {
    		return "UNAUTHENTICATED";
    	}
    	if(path == null || !path.startsWith("/")) {
    		return "UNKNOWN_ROUTE";
    	}
    	
    	String[] segments = path.substring(1).split("/", -1);
    	if(segments.length < 2 || segments[1].isEmpty()) {
    		return "UNKNOWN_ROUTE";
    	}
    	switch(segments[0]) {
    	case "users":
    		break;
    	case "orders":
    		break;
    	default:
    		return "UNKNOWN_ROUTE";
    	}
    	
    	String owner = segments[1];
    	TokenInfo tempInfo = tokens.get(token);
    	if(tempInfo.role.equals("admin") || tempInfo.userId.equals(owner)) {
    		return "OK";
    	}
    	
        return "BOLA_FORBIDDEN";
    }

    /*
     * TODO (Stage 3): Positive-allowlist schema validation.
     * - For GET: return true only if body is null, empty, or "-".
     * - For POST to "/orders/...": body must contain semicolon-separated
     *   key=value pairs with no duplicate keys and ONLY the keys "item" and
     *   "amount" (both required).
     *   - "item": 1..32 characters, only [A-Za-z0-9_-].
     *   - "amount": integer in [1, 10000].
     * - Any other method, route, or malformed body returns false.
     */
    public boolean validateSchema(String method, String path, String body) {
    	if(method == null) {
    		return false;
    	}else if(method.equals("GET")) {
    		if(body == null || body.isEmpty() || body.equals("-")) {
    			return true;
    		}
    	}else if(method.equals("POST") && path != null && path.startsWith("/orders/")) {
    		if(body == null || body.isEmpty() || body.equals("-")) {
    			return false;
    		}
    		
    		String item = null;
    		String amount = null;
    		Set<String> seenKeys = new HashSet<>();
    		
    		
    		for(String pair : body.split(";", -1)) {
    			int delimiter = pair.indexOf('=');
    			if(!(delimiter > 0 && delimiter < pair.length() - 1)) {
    				return false;
    			}
    			String key = pair.substring(0, delimiter);
    			String value = pair.substring(delimiter + 1);
    			
    			if(!key.equals("item") && !key.equals("amount")) {
    				return false;
    			}else if(!seenKeys.add(key)) {
    				return false;
    			}else if(key.equals("item")) {
    				item = value;
    			}else if(key.equals("amount")) {
    				amount = value;
    			}
    		}
    		
    		if(item == null || amount == null) {
    			return false;
    		}
    		
    		if(!item.matches("[A-Za-z0-9_-]{1,32}")) {
    			return false;
    		}
    		
    		try {
    			int amt = Integer.parseInt(amount);
    			return amt >= 1 && amt <= 10000;
    		} catch(NumberFormatException e) {
    			return false;
    		}
    	}
        return false;
    }

    /*
     * TODO (Stage 4): Evaluate the full defense-in-depth pipeline in order:
     * 1. allowRateLimit(req.ip, req.timestampMs) -> false => DENY 429 "RATE_LIMIT"
     * 2. checkAuthAndBola(req.token, req.path):
     *      "UNAUTHENTICATED" => DENY 401 "UNAUTHENTICATED"
     *      any non-"OK"      => DENY 403 <reason>
     * 3. validateSchema(req.method, req.path, req.body) -> false => DENY 400 "SCHEMA_INVALID"
     * 4. Otherwise => ALLOW 200 "OK" with the authenticated user's userId.
     */
    public Main.Decision evaluate(Main.Request req) {
    	if(!allowRateLimit(req.ip, req.timestampMs)) {
    		return new Main.Decision(false, 429, "RATE_LIMIT", null);
    	}
    	String auth = checkAuthAndBola(req.token, req.path);
        if (auth.equals("UNAUTHENTICATED")) {
            return new Main.Decision(false, 401, "UNAUTHENTICATED", null);
        }
        if (!auth.equals("OK")) {
            return new Main.Decision(false, 403, auth, null);
        }
        if (!validateSchema(req.method, req.path, req.body)) {
            return new Main.Decision(false, 400, "SCHEMA_INVALID", null);
        }
        return new Main.Decision(true, 200, "OK", tokens.get(req.token).userId);
    }
}
