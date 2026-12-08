import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

public class UserLookup {

    private final Connection conn;

    public UserLookup(Connection conn) {
        this.conn = conn;
    }

    public String findEmail(String username) throws Exception {
        String sql = "SELECT email FROM users WHERE username = ? AND active = 1";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, username);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString("email") : null;
            }
        }
    }
}
