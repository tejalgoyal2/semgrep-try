class Repo {
    void find(java.sql.Connection conn, org.springframework.jdbc.core.JdbcTemplate jdbc, String user) throws Exception {
        // ruleid: sql-built-from-strings-java
        conn.createStatement().executeQuery("SELECT * FROM scans WHERE owner = '" + user + "'");
        // ruleid: sql-built-from-strings-java
        jdbc.queryForList(String.format("SELECT * FROM scans WHERE owner = '%s'", user));
        // ruleid: sql-built-from-strings-java
        em.createQuery("FROM Scan s WHERE s.owner = '" + user + "'");
        // ok: sql-built-from-strings-java
        jdbc.queryForList("SELECT * FROM scans WHERE owner = ?", user);
    }
}
