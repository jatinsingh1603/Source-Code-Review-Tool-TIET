#ifdef PORTAL_DEBUG
#define PORTAL_LOG(message) printf("%s\n", message)
#else
#define PORTAL_LOG(message)
#endif

void open_portal(const char *portal_name)
{
    PORTAL_LOG(portal_name);
}
