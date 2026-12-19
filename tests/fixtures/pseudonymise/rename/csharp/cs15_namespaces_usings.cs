using System;
using Registry = Thapar.Admissions.Registry;

namespace Thapar.Admissions
{
    public class MeritList
    {
        public string TopRank(Registry.Applicant firstApplicant) => firstApplicant.ToString();
    }
}
