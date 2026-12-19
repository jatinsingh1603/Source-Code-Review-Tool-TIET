public delegate void SeatAllotted(string candidateId);

public class CounsellingRound
{
    public event SeatAllotted OnAllotment;

    public void Allot(string candidateId)
    {
        OnAllotment?.Invoke(candidateId);
    }
}
