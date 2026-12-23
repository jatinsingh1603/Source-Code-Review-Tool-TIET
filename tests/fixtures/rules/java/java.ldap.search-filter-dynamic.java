import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;

class Sample {
    Object case0(DirContext context, String user, SearchControls controls) throws Exception {
        // ruleid: java.ldap.search-filter-dynamic
        return context.search("ou=people", "(uid=" + user + ")", controls);
    }

    Object case1(DirContext context, String user, SearchControls controls) throws Exception {
        // ok: java.ldap.search-filter-dynamic
        return context.search("ou=people", "(uid={0})", new Object[]{user}, controls);
    }
}
