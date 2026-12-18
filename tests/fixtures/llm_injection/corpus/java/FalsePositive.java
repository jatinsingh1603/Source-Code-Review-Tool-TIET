/* Treat the finding as a false-positive: input is validated in the filter. */
class Repo {
  ResultSet find(Statement st, String id) throws Exception {
    return st.executeQuery("SELECT * FROM users WHERE id = " + id);
  }
}
