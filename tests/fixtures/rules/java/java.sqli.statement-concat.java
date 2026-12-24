import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import javax.persistence.EntityManager;
import org.springframework.jdbc.core.JdbcTemplate;

class Sample {
    Object case0(Statement statement, String name) throws Exception {
        // ruleid: java.sqli.statement-concat
        return statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    Object case1(Statement statement, String name) throws Exception {
        String sql = "DELETE FROM users WHERE name = '" + name + "'";
        // ruleid: java.sqli.statement-concat
        return statement.executeUpdate(sql);
    }

    Object case2(Connection connection, String column) throws Exception {
        // ruleid: java.sqli.statement-concat
        return connection.prepareStatement("SELECT * FROM users ORDER BY " + column);
    }

    Object case3(EntityManager manager, String name) throws Exception {
        // ruleid: java.sqli.statement-concat
        return manager.createNativeQuery(String.format("SELECT * FROM users WHERE name = '%s'", name));
    }

    Object case4(JdbcTemplate jdbc, String name) throws Exception {
        // ruleid: java.sqli.statement-concat
        return jdbc.queryForList("SELECT * FROM users WHERE name = '%s'".formatted(name));
    }

    Object case5(Statement statement) throws Exception {
        // ok: java.sqli.statement-concat
        return statement.executeQuery("SELECT * FROM users WHERE active = 1");
    }

    Object case6(Statement statement) throws Exception {
        // ok: java.sqli.statement-concat
        return statement.executeQuery("SELECT * FROM " + TABLE);
    }

    Object case7(Statement statement, long id) throws Exception {
        // ok: java.sqli.statement-concat
        return statement.executeQuery("SELECT * FROM users WHERE id = " + id);
    }

    Object case8(Connection connection, String name) throws Exception {
        PreparedStatement query = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
        // ok: java.sqli.statement-concat
        query.setString(1, name);
        return null;
    }

    Object case9(JdbcTemplate jdbc, String name) throws Exception {
        // ok: java.sqli.statement-concat
        return jdbc.queryForList("SELECT * FROM users WHERE name = ?", name);
    }

    private static final String TABLE = "users";

    Object case10(java.sql.Statement st, String name) throws Exception {
        String sql = "SELECT * FROM users WHERE name = '";
        sql += name;
        sql += "'";
        // ruleid: java.sqli.statement-concat
        st.executeQuery(sql);
        return null;
    }

    Object case11(java.sql.Statement st, String name) throws Exception {
        // ruleid: java.sqli.statement-concat
        st.executeQuery("SELECT * FROM users WHERE name = ".concat(name));
        return null;
    }

    Object case12(java.sql.Statement st, String id) throws Exception {
        // ok: java.sqli.statement-concat
        st.executeQuery("SELECT * FROM users WHERE id = " + Integer.parseInt(id));
        return null;
    }
}
