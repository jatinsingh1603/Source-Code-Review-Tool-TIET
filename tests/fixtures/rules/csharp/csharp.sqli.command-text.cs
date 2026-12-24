using System.Data.SqlClient;

class A
{
    object M(SqlConnection conn, string id)
    {
        // ruleid: csharp.sqli.command-text
        return new SqlCommand("SELECT * FROM t WHERE id = " + id, conn);
    }
}

class B
{
    object M(SqlConnection conn, string id)
    {
        // ruleid: csharp.sqli.command-text
        return new SqlCommand($"SELECT * FROM t WHERE id = {id}", conn);
    }
}

class C
{
    object M(SqlConnection conn)
    {
        // ok: csharp.sqli.command-text
        return new SqlCommand("SELECT * FROM t WHERE id = @id", conn);
    }
}

class Case3
{
    object M(SqlCommand command, string name)
    {
        // ruleid: csharp.sqli.command-text
        command.CommandText = "SELECT * FROM Users WHERE Name = '" + name + "'";
    }
}

class Case4
{
    object M(IDbConnection db, string name)
    {
        // ruleid: csharp.sqli.command-text
        return db.Query<User>("SELECT * FROM Users WHERE Name = '" + name + "'");
    }
}

class Case5
{
    object M(string name)
    {
        // ruleid: csharp.sqli.command-text
        return new System.Data.SqlClient.SqlCommand("SELECT * FROM Users WHERE Name = '" + name + "'");
    }
}

class Case6
{
    object M(int id)
    {
        // ok: csharp.sqli.command-text
        return new SqlCommand($"SELECT * FROM Users WHERE Id = {id}");
    }
}

class Case7
{
    object M(ICommand command, object parameter)
    {
        // ok: csharp.sqli.command-text
        return command.Execute(parameter);
    }
}

class Case8
{
    object M(Greeter greeter, string name)
    {
        // ok: csharp.sqli.command-text
        return greeter.Execute($"Hello {name}");
    }
}
