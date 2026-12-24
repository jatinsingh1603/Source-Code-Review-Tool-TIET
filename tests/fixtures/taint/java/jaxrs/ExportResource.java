package com.example.export;

import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.QueryParam;
import java.io.IOException;

@Path("/exports")
public class ExportResource {
    @Inject EntityManager em;

    @GET
    @Path("/{kind}")
    public Object list(@PathParam("kind") String kind, @QueryParam("limit") int limit) {
        em.createNativeQuery("SELECT * FROM export LIMIT " + limit).getResultList();
        return em.createNativeQuery("SELECT * FROM " + kind).getResultList(); // taint: http_param.sql
    }

    @POST
    public void run(String body) throws IOException {
        Runtime.getRuntime().exec(new String[] {"sh", "-c", body}); // taint: http_param.shell
    }
}
