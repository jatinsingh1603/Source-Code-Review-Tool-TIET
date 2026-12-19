public class HostelAllotment
{
    private int roomCapacity;

    public void Validate(int requestedBeds)
    {
        if (requestedBeds > roomCapacity)
        {
            throw new System.ArgumentOutOfRangeException(nameof(requestedBeds), nameof(roomCapacity));
        }
    }
}
