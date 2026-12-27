# Killed driver without an IOMMU

A killed driver whose device no IOMMU holds back (`no-iommu` mode without an IOMMU, or test mode) keeps all its frames allocated until reboot, those of its last kill too, and the driver started again gets its whole memory budget anew.

- Class: Minor
- Why: At most the memory of four instances of each driver is lost, never reused while its device may reach it; the budgets of the services can then add up to more than is free, so another service can be refused memory within its own budget
- Stage: 3 (item 15), with a device reset between instances
