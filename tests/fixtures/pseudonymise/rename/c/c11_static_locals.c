int next_token_number(void)
{
    static int issued_tokens = 0;
    issued_tokens++;
    return issued_tokens;
}
